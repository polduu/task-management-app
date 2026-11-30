package com.polduu.service.email;

import com.polduu.model.AuthProvider;

public record AccountUnlinkedEvent(String email, AuthProvider provider) {}
