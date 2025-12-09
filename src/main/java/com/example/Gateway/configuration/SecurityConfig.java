package com.example.Gateway.configuration;


import com.example.Gateway.jwtFIles.JWTFilter;
import com.example.Gateway.jwtFIles.MyUserDetailsService;
import com.example.Gateway.security.filter.SecurityGatewayFilter;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

@Configuration
@EnableMethodSecurity
public class SecurityConfig {

    @Autowired
    MyUserDetailsService myUserDetailsService;
    @Autowired
    private JWTFilter jwtFilter;
    @Autowired
    private SecurityGatewayFilter securityGatewayFilter;

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception
    {
        return http
                // Enable CORS with default configuration (uses WebMvcConfigurer settings)
                // CORS filter runs first in the chain
                .cors(Customizer.withDefaults())
                .csrf(csrf->csrf.disable())
                .sessionManagement(session->
                        session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .httpBasic(Customizer.withDefaults())
                .authorizeHttpRequests(req->
                        req.requestMatchers("/public/**", "/api/admin/blocklist/**", "/api/admin/events/**", "/api/security/events/**").permitAll().
                        anyRequest().authenticated()
                                )
                // Filter chain order:
                // 1. CORS Filter (Spring default, enabled above)
                // 2. SecurityGatewayFilter (runs first to check blocklist and detect threats)
                // 3. JWTFilter (runs after SecurityGatewayFilter for JWT validation)
                // 4. UsernamePasswordAuthenticationFilter (Spring default)
                .addFilterBefore(securityGatewayFilter, UsernamePasswordAuthenticationFilter.class)
                .addFilterAfter(jwtFilter, SecurityGatewayFilter.class)
                .build();
    }

    @Bean
    public AuthenticationProvider authenticationProvider()
    {
        DaoAuthenticationProvider authProvider = new DaoAuthenticationProvider();
        authProvider.setPasswordEncoder(passwordEncoder());
        authProvider.setUserDetailsService(myUserDetailsService);
        return authProvider;
    }

    @Bean
    public AuthenticationManager authenticationManager(AuthenticationConfiguration configuration) throws Exception {
        return configuration.getAuthenticationManager();
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }
}
