package com.SpringSecurity.Security.JWT;

import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.MalformedJwtException;
import io.jsonwebtoken.UnsupportedJwtException;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.security.Key;
import java.util.Date;

@Component
public class JwtUtils {
    //CORE UTILITY CLASS FOR CREATING PARSING AND VALIDATING JWTS...

    @Value("${spring.app.jwtExpirationMs}")
    private int JwtExpirationTimeMs; //VALIDITY PERIOD OF THE TOKEN
    @Value("${spring.app.jwtSecret}")
    private String jwtSecret; //SECRET KEY TO VERIFY THE JWT

    //GETTING THE LOGS
    private static final Logger logger = LoggerFactory.getLogger(JwtUtils.class);
    //GETTING JWT FROM THE REQUEST
    public String getJwtFromHeader(HttpServletRequest request){
        String bearerToken = request.getHeader("Authorization"); //READS THE AUTHORIZATION HEADER
        logger.debug("Authorization header: {}", bearerToken);
        if(bearerToken!=null && bearerToken.startsWith("Bearer ")){
            return bearerToken.substring(7); // REMOVE BEARER AND RETURNS THE TOKEN
        }
        return null;
    }

    //GENERATING TOKEN FROM USERNAME
    public String generateTokenFromUserName(UserDetails userDetails){
        String userName = userDetails.getUsername();
        return Jwts.builder()
                .subject(userName) //ADD THE USERNAME AS THE SUBJECT CLAIM
                .issuedAt(new Date()) //SETS THE CURRENT TIME
                .expiration(new Date(new Date().getTime() + JwtExpirationTimeMs)) //SETS EXPIRY
                .signWith(key()) //SIGN TOKEN WITH SECRET KEY
                .compact(); //FINALIZE AND RETURN THE STRING JWT

    }

    //GETTING USERNAME FROM JWT TOKEN
    public String getUserNameFromJwtToken(String token){
        return Jwts.parser()
                .verifyWith((SecretKey) key())    //SECRET KEY TO VALIDATE
                .build()
                .parseSignedClaims(token) //PASS THE JWT AND EXTRACT THE CLAIMS
                .getPayload()
                .getSubject();
    }

    //GENERATE SIGNING KEY
    public Key key(){
        return Keys.hmacShaKeyFor(Decoders.BASE64.decode(jwtSecret));
    }

    //VALIDATE JWT TOKEN
    public boolean validateJwtToken(String authToken){
        try{
            System.out.println("Validate");
            Jwts.parser()
                    .verifyWith((SecretKey) key())
                    .build()
                    .parseSignedClaims(authToken);
            return true;
        }catch (MalformedJwtException exception){
            logger.error("Invalid JWT token: {}", exception.getMessage());
        }catch (ExpiredJwtException exception){
            logger.error("Expired JWT token: {}", exception.getMessage());
        }catch (UnsupportedJwtException exception){
            logger.error("Unsupported JWT token: {}", exception.getMessage());
        }catch (IllegalArgumentException exception){
            logger.error("Empty String JWT token: {}", exception.getMessage());
        }
        return false;
    }

}
