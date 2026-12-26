package com.rhsa.manager.security;

import com.rhsa.manager.config.AppProperties;
import com.rhsa.manager.login.WsoHandlers;
import com.rhsa.manager.login.WsoLogin;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestRedirectFilter;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;

/**
 * Two ways in: WSO2 Identity Server (OpenID Connect, set on Settings > Sign-in) for the team, and one local administrator
 * from the configuration, which keeps working when WSO2 does not. WsoLogin decides who is an administrator.
 * The API also requires the CSRF token from the XSRF-TOKEN cookie (sent back by the UI as X-XSRF-TOKEN).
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
    SecurityFilterChain filterChain(HttpSecurity http, WsoLogin wso, WsoHandlers wsoWeb) throws Exception {
        CsrfTokenRequestAttributeHandler csrfHandler = new CsrfTokenRequestAttributeHandler();
        csrfHandler.setCsrfRequestAttributeName(null); // token resolved on every request, so the cookie is always set
        http
                // The page itself (HTML, JavaScript, fonts) holds no data and includes the login form. All data is behind /api.
                .authorizeHttpRequests(a -> a
                        .requestMatchers("/api/hosts/patch").access((who, c) -> new AuthorizationDecision(wso.isAdmin(who.get())))
                        // Everything on the Settings page
                        .requestMatchers("/api/settings/**", "/api/catalog/**", "/api/rules/**", "/api/audit/**").access((who, c) -> new AuthorizationDecision(wso.isAdmin(who.get())))
                        .requestMatchers("/api/**").access((who, c) -> new AuthorizationDecision(wso.mayUse(who.get())))
                        .requestMatchers("/actuator/health", "/login", "/error").permitAll()
                        .requestMatchers("/actuator/**").denyAll()
                        .requestMatchers(HttpMethod.GET, "/**").permitAll()
                        .anyRequest().authenticated())
                .formLogin(f -> f.loginPage("/").loginProcessingUrl("/login")
                        .successHandler(wsoWeb::localSuccess)
                        .failureHandler((req, res, ex) -> res.setStatus(HttpServletResponse.SC_UNAUTHORIZED)))
                .oauth2Login(o -> o.loginPage("/")
                        .authorizationEndpoint(e -> e.authorizationRequestResolver(wsoWeb.resolver()))
                        .tokenEndpoint(t -> t.accessTokenResponseClient(r -> wsoWeb.token(r)))
                        .userInfoEndpoint(u -> u.oidcUserService(wsoWeb::user))
                        .successHandler(wsoWeb::success).failureHandler(wsoWeb::failure))
                .addFilterBefore(wsoWeb.guard(), OAuth2AuthorizationRequestRedirectFilter.class)
                .logout(l -> l.logoutSuccessHandler(wsoWeb::signedOut))
                .requestCache(c -> c.disable()) // no session before the login
                .csrf(c -> c.csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse())
                        .csrfTokenRequestHandler(csrfHandler))
                .exceptionHandling(e -> e.authenticationEntryPoint((req, res, ex) -> res.sendError(HttpServletResponse.SC_UNAUTHORIZED))
                        .accessDeniedHandler((req, res, ex) -> wsoWeb.denied(req, res, ex)))
                .headers(h -> h.frameOptions(Customizer.withDefaults()).contentSecurityPolicy(p -> p.policyDirectives(
                        "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; frame-ancestors 'none'; form-action 'self'; base-uri 'self'")));
        return http.build();
    }
}
