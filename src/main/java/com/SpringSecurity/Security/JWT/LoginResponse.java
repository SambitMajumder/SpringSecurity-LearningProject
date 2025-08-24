package com.SpringSecurity.Security.JWT;

import java.util.List;

public class LoginResponse {
    private String jwtToken;
    private String userName;
    private List<String> roles;

    public LoginResponse(List<String> roles, String userName, String jwtToken) {
        this.roles = roles;
        this.userName = userName;
        this.jwtToken = jwtToken;
    }

    public String getJwtToken() {
        return jwtToken;
    }

    public void setJwtToken(String jwtToken) {
        this.jwtToken = jwtToken;
    }

    public String getUserName() {
        return userName;
    }

    public void setUserName(String userName) {
        this.userName = userName;
    }

    public List<String> getRoles() {
        return roles;
    }

    public void setRoles(List<String> roles) {
        this.roles = roles;
    }
}
