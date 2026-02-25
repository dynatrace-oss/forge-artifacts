package com.vuln;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;

public class UserData {

    @NotBlank(message = "Username is required")
    private String username;

    @Email(message = "Invalid email format")
    @NotBlank(message = "Email is required")
    private String email;

    // SENSITIVE FIELD: Should be protected by disallowedFields
    private Boolean isAdmin = false;

    // SENSITIVE FIELD: Should be protected by disallowedFields
    private String role = "user";

    public UserData() {
    }

    public String getUsername() {
        return username;
    }

    public void setUsername(String username) {
        this.username = username;
    }

    public String getEmail() {
        return email;
    }

    public void setEmail(String email) {
        this.email = email;
    }

    public Boolean getIsAdmin() {
        return isAdmin;
    }

    public void setIsAdmin(Boolean isAdmin) {
        this.isAdmin = isAdmin;
    }

    public String getRole() {
        return role;
    }

    public void setRole(String role) {
        this.role = role;
    }
}
