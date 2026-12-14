package com.bootcamp.api_gateway.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.JwtParser;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;

@Component
public class JwtAuthenticationFilter implements GlobalFilter, Ordered {

    private static final Logger log = LoggerFactory.getLogger(JwtAuthenticationFilter.class);
    private static final String BEARER_PREFIX = "Bearer ";
    private static final String ROLE_CLAIM = "role";
    private static final String ADMIN_ROLE = "ADMIN";
    private static final int MIN_SECRET_LENGTH = 32;

    private final JwtParser jwtParser;

    public JwtAuthenticationFilter(@Value("${jwt.secret}") String secret) {
        if (secret == null || secret.length() < MIN_SECRET_LENGTH) {
            throw new IllegalStateException("JWT_SECRET must have at least " + MIN_SECRET_LENGTH + " characters");
        }
        this.jwtParser = Jwts.parser()
                .verifyWith(Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8)))
                .build();
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        ServerHttpRequest request = exchange.getRequest();
        String path = request.getPath().value();
        if (isPublic(path)) {
            return chain.filter(exchange);
        }

        String header = request.getHeaders().getFirst(HttpHeaders.AUTHORIZATION);
        if (header == null || !header.startsWith(BEARER_PREFIX)) {
            log.debug("Missing bearer token for {} {}", request.getMethod(), path);
            return reject(exchange, HttpStatus.UNAUTHORIZED);
        }

        Claims claims;
        try {
            claims = jwtParser.parseSignedClaims(header.substring(BEARER_PREFIX.length())).getPayload();
        } catch (JwtException | IllegalArgumentException ex) {
            log.debug("Invalid token for {} {}: {}", request.getMethod(), path, ex.getMessage());
            return reject(exchange, HttpStatus.UNAUTHORIZED);
        }

        HttpMethod method = request.getMethod();
        boolean admin = ADMIN_ROLE.equals(claims.get(ROLE_CLAIM));
        if (!admin && (HttpMethod.PUT.equals(method) || HttpMethod.DELETE.equals(method))) {
            log.debug("User {} without role ADMIN cannot {} {}", claims.getSubject(), method, path);
            return reject(exchange, HttpStatus.FORBIDDEN);
        }
        return chain.filter(exchange);
    }

    @Override
    public int getOrder() {
        return -1;
    }

    private boolean isPublic(String path) {
        return path.equals("/auth") || path.startsWith("/auth/");
    }

    private Mono<Void> reject(ServerWebExchange exchange, HttpStatus status) {
        exchange.getResponse().setStatusCode(status);
        return exchange.getResponse().setComplete();
    }
}
