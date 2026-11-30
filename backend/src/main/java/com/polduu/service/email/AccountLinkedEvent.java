package com.polduu.service.email;

import com.polduu.model.AuthProvider;

public record AccountLinkedEvent(String email, AuthProvider provider) {}
