package com.example.auth.dto;

public class AuthResponse {
    private final Long id;
    private final String username;
    private final String message;

    public AuthResponse(Long id, String username, String message) {
        this.id = id;
        this.username = username;
        this.message = message;
    }

    public Long getId() { return id; }
    public String getUsername() { return username; }
    public String getMessage() { return message; }
}
