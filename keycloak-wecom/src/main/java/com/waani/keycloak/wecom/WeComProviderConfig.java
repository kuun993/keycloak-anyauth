package com.waani.keycloak.wecom;

import org.keycloak.broker.oidc.OAuth2IdentityProviderConfig;
import org.keycloak.models.IdentityProviderModel;

/**
 * @author waani
 * @since 2026/5/15
 */
public class WeComProviderConfig extends OAuth2IdentityProviderConfig {
    public WeComProviderConfig(IdentityProviderModel model) {
        super(model);
    }
    public WeComProviderConfig() {
    }
    public String getAgentId() {
        return getConfig().get("agentId");
    }
}
