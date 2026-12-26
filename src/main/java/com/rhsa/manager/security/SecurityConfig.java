package com.rhsa.manager.security;

import com.rhsa.manager.config.AppProperties;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;

/**
 * Form login with one admin account from configuration. Session cookie is SameSite=Strict and the API
 * also requires the CSRF token from the XSRF-TOKEN cookie (sent back by the UI as X-XSRF-TOKEN).
 * For LDAP/AD, replace the UserDetailsService bean.
 */
@Configuration
public class SecurityConfig {

    @Bean
    PasswordEncoder passwordEncoder() {
        return PasswordEncoderFactories.createDelegatingPasswordEncoder();
    }

    @Bean
    UserDetailsService users(AppProperties props, PasswordEncoder encoder) {
        String pw = props.getSecurity().getAdminPassword();
        if (pw == null || pw.length() < 12) {
            throw new IllegalStateException("Set RHSA_ADMIN_PASSWORD (rhsa.security.admin-password) to at least 12 characters. "
                    + "A {bcrypt}... hash is accepted too.");
        }
        String stored = pw.startsWith("{") ? pw : encoder.encode(pw);
        return new InMemoryUserDetailsManager(User.withUsername(props.getSecurity().getAdminUser())
                .password(stored).roles("ADMIN").build());
    }

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        CsrfTokenRequestAttributeHandler csrfHandler = new CsrfTokenRequestAttributeHandler();
        csrfHandler.setCsrfRequestAttributeName(null); // token resolved on every request, so the cookie is always set
        http
                // The page itself (HTML, JavaScript, fonts) holds no data and includes the login form. All data is behind /api.
                .authorizeHttpRequests(a -> a
                        .requestMatchers("/api/**").authenticated()
                        .requestMatchers("/actuator/health", "/login", "/error").permitAll()
                        .requestMatchers("/actuator/**").denyAll()
                        .requestMatchers(HttpMethod.GET, "/**").permitAll()
                        .anyRequest().authenticated())
                .formLogin(f -> f.loginPage("/").loginProcessingUrl("/login")
                        .successHandler((req, res, auth) -> res.setStatus(HttpServletResponse.SC_NO_CONTENT))
                        .failureHandler((req, res, ex) -> res.setStatus(HttpServletResponse.SC_UNAUTHORIZED)))
                .logout(l -> l.logoutSuccessHandler((req, res, auth) -> res.setStatus(HttpServletResponse.SC_NO_CONTENT)))
                .requestCache(c -> c.disable()) // no session before the login
                .csrf(c -> c.csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse())
                        .csrfTokenRequestHandler(csrfHandler))
                .exceptionHandling(e -> e.authenticationEntryPoint((req, res, ex) -> res.sendError(HttpServletResponse.SC_UNAUTHORIZED)))
                .headers(h -> h.frameOptions(Customizer.withDefaults()).contentSecurityPolicy(p -> p.policyDirectives(
                        "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; frame-ancestors 'none'; form-action 'self'; base-uri 'self'")));
        return http.build();
    }
}
