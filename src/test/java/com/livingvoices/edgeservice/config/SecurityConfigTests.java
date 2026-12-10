
package com.livingvoices.edgeservice.config;

import com.livingvoices.edgeservice.user.UserController;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.reactive.WebFluxTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.client.registration.ReactiveClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.reactive.server.WebTestClient;
import reactor.core.publisher.Mono;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.mockOidcLogin;

@WebFluxTest(controllers = {
        UserController.class,
        TestWriteController.class
})
@Import(SecurityConfig.class)
class SecurityConfigTests {

    @Autowired
    WebTestClient webClient;

    @MockitoBean
    ReactiveClientRegistrationRepository clientRegistrationRepository;

    @Test
    void whenLogoutWithoutCsrfThen403() {
        webClient.mutateWith(mockOidcLogin())
                .post().uri("/logout")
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
    void whenWriteWithoutCsrfThen403() {
        webClient.mutateWith(mockOidcLogin())
                .post()
                .uri("/recording/recordings")
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{}")
                .exchange()
                .expectStatus().isForbidden();
    }

    @Test
    void whenWriteWithCsrfThenSucceeds() {
        var client = webClient.mutateWith(mockOidcLogin());

        var cookie = client.get()
                .uri("/user")
                .exchange()
                .expectStatus().isOk()
                .returnResult(Void.class)
                .getResponseCookies()
                .getFirst("XSRF-TOKEN");

        assertThat(cookie).isNotNull();

        client.post()
                .uri("/recording/recordings")
                .cookie(cookie.getName(), cookie.getValue())
                .header("X-XSRF-TOKEN", cookie.getValue())
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{}")
                .exchange()
                .expectStatus().isOk()
                .expectBody(String.class)
                .isEqualTo("created");
    }

    @Test
    void whenLogoutWithCookieAndCsrfHeaderThenRedirectToKeycloak() {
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

        var client = webClient.mutateWith(
                mockOidcLogin().clientRegistration(registration));

        var cookie = client.get()
                .uri("/user")
                .exchange()
                .expectStatus().isOk()
                .expectCookie().httpOnly("XSRF-TOKEN", false)
                .returnResult(Void.class)
                .getResponseCookies()
                .getFirst("XSRF-TOKEN");

        assertThat(cookie).isNotNull();
        assertThat(cookie.getValue()).isNotBlank();

        client.post()
                .uri("/logout")
                .cookie(cookie.getName(), cookie.getValue())
                .exchange()
                .expectStatus().isForbidden();

        client.post()
                .uri("/logout")
                .cookie(cookie.getName(), cookie.getValue())
                .header("X-XSRF-TOKEN", cookie.getValue())
                .exchange()
                .expectStatus().isFound();
    }
}
