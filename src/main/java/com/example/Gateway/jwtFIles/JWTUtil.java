package com.example.Gateway.jwtFIles;

import com.example.Gateway.configuration.SecurityGatewayProperties;
import io.jsonwebtoken.*;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.security.NoSuchAlgorithmException;
import java.sql.Date;
import java.util.Base64;

@Component
public class JWTUtil {

    private String secretKey;
    
    @Autowired
    private SecurityGatewayProperties properties;
    
    public JWTUtil()
    {
        try{
            KeyGenerator keyGenerator = KeyGenerator.getInstance("HmacSHA256");
            SecretKey sk = keyGenerator.generateKey();
            secretKey = Base64.getEncoder().encodeToString(sk.getEncoded());
        }catch(NoSuchAlgorithmException e)
        {
            e.printStackTrace();
        }
    }
    public String getTokenFromRequest(HttpServletRequest request)
    {
        String token = request.getHeader("Authorization");
        if(token!=null && token.startsWith("Bearer "))
        {
            token = token.substring(7);
            return token;
        }
        return null;
    }

    public String getUsernameFromJWT(String token)
    {
        return Jwts.parser().setSigningKey(key())
                .parseClaimsJws(token)
                .getBody().getSubject();
    }

    public boolean validateToken(String token)
    {
        try{
            JwtParser parser = Jwts.parser().setSigningKey(key());
            Claims claims = parser.parseClaimsJws(token).getBody();
            
            // Validate issuer if configured
            if (properties != null && properties.getJwt().isValidateIssuer()) {
                String expectedIssuer = properties.getJwt().getIssuer();
                String actualIssuer = claims.getIssuer();
                if (expectedIssuer != null && !expectedIssuer.equals(actualIssuer)) {
                    return false;
                }
            }
            
            return true;
        }catch(MalformedJwtException | ExpiredJwtException | UnsupportedJwtException |
               IllegalArgumentException e){
            e.printStackTrace();
        }
        return false;
    }
    
    /**
     * Validates token and returns validation result with details.
     * Used by enhanced JWTFilter to distinguish between different failure types.
     */
    public ValidationResult validateTokenWithDetails(String token) {
        try {
            JwtParser parser = Jwts.parser().setSigningKey(key());
            Claims claims = parser.parseClaimsJws(token).getBody();
            
            // Validate issuer if configured
            if (properties != null && properties.getJwt().isValidateIssuer()) {
                String expectedIssuer = properties.getJwt().getIssuer();
                String actualIssuer = claims.getIssuer();
                if (expectedIssuer != null && !expectedIssuer.equals(actualIssuer)) {
                    return new ValidationResult(false, "Invalid issuer");
                }
            }
            
            return new ValidationResult(true, "Valid");
        } catch (ExpiredJwtException e) {
            return new ValidationResult(false, "Token expired");
        } catch (MalformedJwtException e) {
            return new ValidationResult(false, "Malformed token");
        } catch (UnsupportedJwtException e) {
            return new ValidationResult(false, "Unsupported token");
        } catch (IllegalArgumentException e) {
            return new ValidationResult(false, "Invalid token");
        } catch (Exception e) {
            return new ValidationResult(false, "Validation error: " + e.getMessage());
        }
    }
    
    /**
     * Result of token validation with details about failure reason.
     */
    public static class ValidationResult {
        private final boolean valid;
        private final String message;
        
        public ValidationResult(boolean valid, String message) {
            this.valid = valid;
            this.message = message;
        }
        
        public boolean isValid() {
            return valid;
        }
        
        public String getMessage() {
            return message;
        }
    }


    public String createJWTFromUsername(String username)
    {
        return Jwts.builder().setSubject(username).setIssuedAt(new Date(System.currentTimeMillis()))
                .setExpiration(new Date(System.currentTimeMillis()+60*60*30000))
                .signWith(key())
                .compact();
    }

    

    public SecretKey key()
    {
        return Keys.hmacShaKeyFor(Decoders.BASE64.decode(secretKey));
    }
}
