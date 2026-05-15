package com.waani.keycloak.wecom;

import org.keycloak.broker.provider.AbstractIdentityProviderFactory;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.broker.social.SocialIdentityProviderFactory;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;
import java.util.List;

/**
 * @author waani
 * @since 2026/5/15
 */
public class WeComIdentityProviderFactory extends AbstractIdentityProviderFactory<WeComIdentityProvider> implements SocialIdentityProviderFactory<WeComIdentityProvider> {

    public static final String PROVIDER_ID = "wecom";

    @Override
    public String getName() {
        return "WeCom (企业微信)";
    }

    @Override
    public WeComIdentityProvider create(KeycloakSession session, IdentityProviderModel model) {
        return new WeComIdentityProvider(session, new WeComProviderConfig(model));
    }

    @Override
    public WeComProviderConfig createConfig() {
        return new WeComProviderConfig();
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return ProviderConfigurationBuilder.create()
                .property().name("agentId")
                .label("AgentID")
                .helpText("企业微信应用的 AgentID")
                .type(ProviderConfigProperty.STRING_TYPE)
                .add()
                .build();
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }
}