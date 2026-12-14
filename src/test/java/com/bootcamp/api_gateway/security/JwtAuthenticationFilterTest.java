package com.bootcamp.api_gateway.security;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class JwtAuthenticationFilterTest {

    private static final String SECRET = "test-secret-test-secret-test-secret-1234";
    private static final String OTHER_SECRET = "other-secret-other-secret-other-secret-99";
    private static final String PRODUCTS_PATH = "/products/1";

    private final JwtAuthenticationFilter filter = new JwtAuthenticationFilter(SECRET);

    @Mock
    private GatewayFilterChain chain;

    @ParameterizedTest
    @ValueSource(strings = {"/auth/login", "/auth/register", "/auth"})
    void filter_whenPathIsPublic_passesWithoutToken(String path) {
        MockServerWebExchange exchange = MockServerWebExchange.from(MockServerHttpRequest.post(path));
        when(chain.filter(exchange)).thenReturn(Mono.empty());

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        verify(chain).filter(exchange);
        assertThat(exchange.getResponse().getStatusCode()).isNull();
    }

    @Test
    void filter_whenPathOnlyStartsWithAuthText_requiresToken() {
        MockServerWebExchange exchange = MockServerWebExchange.from(MockServerHttpRequest.get("/authors"));

        assertRejected(exchange, HttpStatus.UNAUTHORIZED);
    }

    @Test
    void filter_whenAuthorizationHeaderIsMissing_returnsUnauthorized() {
        MockServerWebExchange exchange = MockServerWebExchange.from(MockServerHttpRequest.get(PRODUCTS_PATH));

        assertRejected(exchange, HttpStatus.UNAUTHORIZED);
    }

    @Test
    void filter_whenHeaderHasNoBearerPrefix_returnsUnauthorized() {
        String token = token(SECRET, "CUSTOMER", Instant.now().plus(Duration.ofHours(1)));
        MockServerWebExchange exchange = MockServerWebExchange.from(MockServerHttpRequest.get(PRODUCTS_PATH)
                .header(HttpHeaders.AUTHORIZATION, "Basic " + token));

        assertRejected(exchange, HttpStatus.UNAUTHORIZED);
    }

    @Test
    void filter_whenTokenIsMalformed_returnsUnauthorized() {
        MockServerWebExchange exchange = exchange(HttpMethod.GET, "not-a-jwt");

        assertRejected(exchange, HttpStatus.UNAUTHORIZED);
    }

    @Test
    void filter_whenTokenIsEmpty_returnsUnauthorized() {
        MockServerWebExchange exchange = exchange(HttpMethod.GET, "");

        assertRejected(exchange, HttpStatus.UNAUTHORIZED);
    }

    @Test
    void filter_whenTokenIsSignedWithAnotherSecret_returnsUnauthorized() {
        String token = token(OTHER_SECRET, "ADMIN", Instant.now().plus(Duration.ofHours(1)));
        MockServerWebExchange exchange = exchange(HttpMethod.GET, token);

        assertRejected(exchange, HttpStatus.UNAUTHORIZED);
    }

    @Test
    void filter_whenTokenIsExpired_returnsUnauthorized() {
        String token = token(SECRET, "ADMIN", Instant.now().minus(Duration.ofMinutes(5)));
        MockServerWebExchange exchange = exchange(HttpMethod.GET, token);

        assertRejected(exchange, HttpStatus.UNAUTHORIZED);
    }

    @Test
    void filter_whenCustomerSendsGet_passes() {
        assertPasses(exchange(HttpMethod.GET, validToken("CUSTOMER")));
    }

    @Test
    void filter_whenCustomerSendsPost_passes() {
        assertPasses(exchange(HttpMethod.POST, validToken("CUSTOMER")));
    }

    @Test
    void filter_whenCustomerSendsPut_returnsForbidden() {
        assertRejected(exchange(HttpMethod.PUT, validToken("CUSTOMER")), HttpStatus.FORBIDDEN);
    }

    @Test
    void filter_whenCustomerSendsDelete_returnsForbidden() {
        assertRejected(exchange(HttpMethod.DELETE, validToken("CUSTOMER")), HttpStatus.FORBIDDEN);
    }

    @Test
    void filter_whenAdminSendsPut_passes() {
        assertPasses(exchange(HttpMethod.PUT, validToken("ADMIN")));
    }

    @Test
    void filter_whenAdminSendsDelete_passes() {
        assertPasses(exchange(HttpMethod.DELETE, validToken("ADMIN")));
    }

    @ParameterizedTest
    @ValueSource(strings = {"PUT", "DELETE"})
    void filter_whenUnknownRoleSendsPutOrDelete_returnsForbidden(String method) {
        assertRejected(exchange(HttpMethod.valueOf(method), validToken("AUDITOR")), HttpStatus.FORBIDDEN);
    }

    @Test
    void filter_whenTokenHasNoRoleAndSendsPut_returnsForbidden() {
        assertRejected(exchange(HttpMethod.PUT, tokenWithoutRole()), HttpStatus.FORBIDDEN);
    }

    @Test
    void filter_whenTokenHasNoRoleAndSendsGet_passes() {
        assertPasses(exchange(HttpMethod.GET, tokenWithoutRole()));
    }

    @Test
    void filter_whenRoleClaimIsNotTextAndSendsDelete_returnsForbidden() {
        String token = Jwts.builder()
                .subject("user-numeric-role")
                .claim("role", 1)
                .expiration(Date.from(Instant.now().plus(Duration.ofHours(1))))
                .signWith(Keys.hmacShaKeyFor(SECRET.getBytes(StandardCharsets.UTF_8)), Jwts.SIG.HS256)
                .compact();

        assertRejected(exchange(HttpMethod.DELETE, token), HttpStatus.FORBIDDEN);
    }

    @Test
    void constructor_whenSecretIsNull_throwsIllegalStateException() {
        assertThatThrownBy(() -> new JwtAuthenticationFilter(null))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("32");
    }

    @Test
    void constructor_whenSecretIsShorterThan32Characters_throwsIllegalStateException() {
        String shortSecret = "x".repeat(31);

        assertThatThrownBy(() -> new JwtAuthenticationFilter(shortSecret))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("32");
    }

    @Test
    void getOrder_returnsMinusOne() {
        assertThat(filter.getOrder()).isEqualTo(-1);
    }

    private void assertPasses(MockServerWebExchange exchange) {
        when(chain.filter(exchange)).thenReturn(Mono.empty());

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        verify(chain).filter(exchange);
        assertThat(exchange.getResponse().getStatusCode()).isNull();
    }

    private void assertRejected(MockServerWebExchange exchange, HttpStatus expectedStatus) {
        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(expectedStatus);
        verifyNoInteractions(chain);
    }

    private MockServerWebExchange exchange(HttpMethod method, String token) {
        return MockServerWebExchange.from(MockServerHttpRequest.method(method, PRODUCTS_PATH)
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token));
    }

    private String validToken(String role) {
        return token(SECRET, role, Instant.now().plus(Duration.ofHours(1)));
    }

    private String tokenWithoutRole() {
        return Jwts.builder()
                .subject("user-without-role")
                .expiration(Date.from(Instant.now().plus(Duration.ofHours(1))))
                .signWith(Keys.hmacShaKeyFor(SECRET.getBytes(StandardCharsets.UTF_8)), Jwts.SIG.HS256)
                .compact();
    }

    private String token(String secret, String role, Instant expiration) {
        Instant issuedAt = expiration.minus(Duration.ofHours(1));
        return Jwts.builder()
                .subject("user-" + role.toLowerCase())
                .claim("role", role)
                .issuedAt(Date.from(issuedAt))
                .expiration(Date.from(expiration))
                .signWith(Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8)), Jwts.SIG.HS256)
                .compact();
    }
}
