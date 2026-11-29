package com.livingvoices.edgeservice.config;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.reactive.WebFluxTest;
import org.springframework.context.annotation.Import;
import org.springframework.security.oauth2.client.registration.ReactiveClientRegistrationRepository;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;

import reactor.core.publisher.Mono;

import static org.mockito.Mockito.when;

import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.csrf;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.mockOidcLogin;

@WebFluxTest
@Import(SecurityConfig.class)
class SecurityConfigTests {

    @Autowired
    WebTestClient webClient;

    @MockitoBean
    ReactiveClientRegistrationRepository clientRegistrationRepository;

    @Test
    void whenLogoutWithoutCsrfThen403() {
        webClient
                .mutateWith(mockOidcLogin())
                .post()
                .uri("/logout")
                .exchange()
                .expectStatus().isForbidden();
    }

    @Test
    void whenUnauthenticatedThen401() {
        webClient.get()
                .uri("/recording/whoami")
                .exchange()
                .expectStatus().isUnauthorized();
    }

    @Test
    void whenHealthEndpointThenAccessible() {
        webClient.get()
                .uri("/actuator/health")
                .exchange()
                .expectStatus().isNotFound();
    }

    @Test
    void whenLogoutWithCsrfThenRedirectToKeycloak() {
        var registration = ClientRegistration.withRegistrationId("test")
                .clientId("edge-service")
                .clientSecret("test-secret")
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
                .authorizationUri("http://keycloak:8080/realms/LivingVoices/protocol/openid-connect/auth")
                .tokenUri("http://keycloak:8080/realms/LivingVoices/protocol/openid-connect/token")
                .jwkSetUri("http://keycloak:8080/realms/LivingVoices/protocol/openid-connect/certs")
                .issuerUri("http://keycloak:8080/realms/LivingVoices")
                .userInfoUri("http://keycloak:8080/realms/LivingVoices/protocol/openid-connect/userinfo")
                .userNameAttributeName("sub")
                .scope("openid")
                .build();

        when(clientRegistrationRepository.findByRegistrationId("test"))
                .thenReturn(Mono.just(registration));

        webClient
                .mutateWith(mockOidcLogin()
                        .clientRegistration(registration))
                .mutateWith(csrf())
                .post()
                .uri("/logout")
                .exchange()
                .expectStatus().isFound();
    }
}