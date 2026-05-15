package com.waani.keycloak.wecom;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriBuilder;

import org.keycloak.broker.oidc.AbstractOAuth2IdentityProvider;
import org.keycloak.broker.provider.AuthenticationRequest;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.broker.provider.IdentityBrokerException;
import org.keycloak.broker.provider.util.SimpleHttp;
import org.keycloak.broker.social.SocialIdentityProvider;
import org.keycloak.events.EventBuilder;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;

/**
 * @author waani
 * @since 2026/5/15
 */
public class WeComIdentityProvider extends AbstractOAuth2IdentityProvider<WeComProviderConfig> implements SocialIdentityProvider<WeComProviderConfig> {

    public static final String AUTH_URL = "https://open.work.weixin.qq.com/wwopen/sso/qrConnect";
    public static final String TOKEN_URL = "https://qyapi.weixin.qq.com/cgi-bin/gettoken";
    public static final String USER_INFO_URL = "https://qyapi.weixin.qq.com/cgi-bin/user/getuserinfo";

    public WeComIdentityProvider(KeycloakSession session, WeComProviderConfig config) {
        super(session, config);
    }

    @Override
    protected UriBuilder createAuthorizationUrl(AuthenticationRequest request) {
        String state = request.getState().getEncoded();
        String redirectUri = request.getRedirectUri();
        logger.infof("Building WeCom auth URL: redirect_uri=%s, state_len=%d", redirectUri, state.length());
        logger.infof("WeCom state (first 50 chars): %s", state.substring(0, Math.min(50, state.length())));
        return UriBuilder.fromUri(AUTH_URL)
                .queryParam("appid", getConfig().getClientId())
                .queryParam("agentid", getConfig().getAgentId())
                .queryParam("redirect_uri", redirectUri)
                .queryParam("state", state);
    }

    @Override
    public Object callback(RealmModel realm, AuthenticationCallback callback, EventBuilder event) {
        return new WeComEndpoint(callback, realm, event);
    }

    @Override
    protected String getDefaultScopes() {
        return "snsapi_base";
    }

    /**
     * 企业微信的回调端点，绕过标准 OAuth2 token 交换流程。
     * <p>
     * 标准 {@link AbstractOAuth2IdentityProvider} 流程会向 token URL 发送 POST 请求（参数为
     * code/redirect_uri/grant_type），但企业微信的 gettoken API 是一个 GET 接口，只接受
     * corpid/corpsecret 作为查询参数，且返回的是 corp access_token（非用户级 token）。
     * 因此需要完全替换回调处理逻辑。
     */
    protected class WeComEndpoint extends Endpoint {

        public WeComEndpoint(AuthenticationCallback callback, RealmModel realm, EventBuilder event) {
            super(callback, realm, event, WeComIdentityProvider.this);
        }

        @Override
        @GET
        public Response authResponse(
                @QueryParam("state") String state,
                @QueryParam("code") String code,
                @QueryParam("error") String error,
                @QueryParam("error_description") String errorDescription) {
            try {
                // 校验 state 参数（防 CSRF）
                if (state == null) {
                    logger.infof("WeCom auth failed: state parameter is null");
                    logger.error("WeCom auth failed: state parameter is missing");
                    return callback.error("Identity provider login failed");
                }

                logger.infof("==== WeCom auth response received ====");
                logger.infof("state='%s' (len=%d)", state, state.length());
                logger.infof("code=%s, error=%s, error_description=%s",
                        code != null ? "present(" + code.length() + " chars)" : "null",
                        error, errorDescription);

                var authSession = callback.getAndVerifyAuthenticationSession(state);
                session.getContext().setAuthenticationSession(authSession);
                logger.infof("WeCom auth session verified successfully");

                // 处理授权错误
                if (error != null && !error.isEmpty()) {
                    logger.infof("WeCom auth error returned: error=%s, description=%s", error, errorDescription);
                    logger.errorf("WeCom auth error returned: %s", error);
                    if ("access_denied".equals(error)) {
                        logger.infof("WeCom auth cancelled by user");
                        return callback.cancelled(getConfig());
                    }
                    return callback.error("Identity provider login failed");
                }

                // 校验 code 参数
                if (code == null || code.isEmpty()) {
                    logger.infof("WeCom auth failed: code parameter is missing (state=%s)", state);
                    logger.errorf("WeCom auth failed: code parameter is missing (state=%s)", state);
                    return callback.error("Identity provider login failed");
                }
                logger.infof("WeCom auth code present, proceeding to fetch access token");

                // === 企业微信 API 调用 ===

                // 1. 获取 corp access_token (GET, 非标准 OAuth2 POST)
                String accessToken = getCorpAccessToken();
                logger.infof("WeCom corp access_token obtained successfully");

                // 2. 用 code 换取 UserId
                BrokeredIdentityContext identity = getUserIdentity(accessToken, code);
                logger.infof("WeCom user identity resolved: userId=%s", identity.getUsername());

                // 3. 将认证会话关联到 identity（IdentityBrokerService.authenticated 需要此项）
                identity.setAuthenticationSession(authSession);

                // 4. 保存 access_token 供后续使用（如同步用户信息）
                identity.getContextData().put("FEDERATED_ACCESS_TOKEN", accessToken);
                identity.getContextData().put("WECOM_ACCESS_TOKEN", accessToken);

                // 5. 完成认证
                logger.infof("WeCom authentication completing for user %s", identity.getUsername());
                return callback.authenticated(identity);

            } catch (IdentityBrokerException e) {
                logger.infof("WeCom auth flow failed (IdentityBrokerException): %s", e.getMessage());
                throw e;
            } catch (WebApplicationException e) {
                logger.infof("WeCom auth flow failed (WebApplicationException): invalid session state");
                logger.errorf("WeCom auth failed: invalid session state '%s' (len=%d). "
                                + "Possible causes: state truncated by WeCom (128-byte limit), "
                                + "or auth session expired.", state, state.length());
                throw new IdentityBrokerException(
                        "WeCom authentication failed: login session expired or invalid. Please try again.", e);
            } catch (Exception e) {
                logger.infof("WeCom auth flow failed (unexpected error): %s", e.getMessage());
                logger.errorf(e, "WeCom auth unexpected error for state '%s'", state);
                throw new IdentityBrokerException("WeCom authentication failed", e);
            }
        }

        private String getCorpAccessToken() {
            try {
                logger.infof("Fetching WeCom corp access_token from %s", TOKEN_URL);
                JsonNode response = SimpleHttp.doGet(TOKEN_URL, session)
                        .param("corpid", getConfig().getClientId())
                        .param("corpsecret", getConfig().getClientSecret())
                        .asJson();

                if (response.has("errcode") && response.get("errcode").asInt() != 0) {
                    String errMsg = response.get("errmsg").asText();
                    int errCode = response.get("errcode").asInt();
                    logger.infof("WeCom gettoken API error: errcode=%d, errmsg=%s", errCode, errMsg);
                    throw new IdentityBrokerException(
                            "WeCom gettoken error: " + errMsg);
                }

                return response.get("access_token").asText();

            } catch (IdentityBrokerException e) {
                logger.infof("WeCom getCorpAccessToken failed: %s", e.getMessage());
                throw e;
            } catch (Exception e) {
                logger.infof("WeCom getCorpAccessToken network/parse error: %s", e.getMessage());
                throw new IdentityBrokerException("Failed to get WeCom access token", e);
            }
        }

        private BrokeredIdentityContext getUserIdentity(String accessToken, String code) {
            try {
                logger.infof("Fetching WeCom user identity from %s", USER_INFO_URL);
                JsonNode response = SimpleHttp.doGet(USER_INFO_URL, session)
                        .param("access_token", accessToken)
                        .param("code", code)
                        .asJson();

                if (response.has("errcode") && response.get("errcode").asInt() != 0) {
                    String errMsg = response.get("errmsg").asText();
                    int errCode = response.get("errcode").asInt();
                    logger.infof("WeCom userinfo API error: errcode=%d, errmsg=%s", errCode, errMsg);
                    throw new IdentityBrokerException(
                            "WeCom userinfo error: " + errMsg);
                }

                String userId = response.get("UserId").asText();
                logger.infof("WeCom userinfo success: userId=%s", userId);

                BrokeredIdentityContext identity = new BrokeredIdentityContext(userId, getConfig());
                identity.setUsername(userId);
                identity.setIdp(WeComIdentityProvider.this);
                return identity;

            } catch (IdentityBrokerException e) {
                logger.infof("WeCom getUserIdentity failed: %s", e.getMessage());
                throw e;
            } catch (Exception e) {
                logger.infof("WeCom getUserIdentity network/parse error: %s", e.getMessage());
                throw new IdentityBrokerException("Failed to get WeCom user identity", e);
            }
        }
    }
}
