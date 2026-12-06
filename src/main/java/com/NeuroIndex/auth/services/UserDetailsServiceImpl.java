package com.NeuroIndex.auth.services;

import com.NeuroIndex.auth.helpers.AuthUserDetails;
import com.NeuroIndex.entity.models.User;
import com.NeuroIndex.auth.repositories.UserRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

import java.util.List;

/*
*   This class is responsible for loading the user in the form of UserDetails object for auth.
*/

@Service
public class UserDetailsServiceImpl implements UserDetailsService {

    @Autowired
    private UserRepository userRepository;

    @Override
    public UserDetails loadUserByUsername(String login) {
        return userRepository.findUserByEmail(login)
                .map(AuthUserDetails::new)
                .orElseGet(() -> {
                    List<User> matches = userRepository.findTop2ByUsername(login);
                    if (matches.size() != 1) {
                        throw new UsernameNotFoundException("Unknown or ambiguous login");
                    }
                    return new AuthUserDetails(matches.getFirst());
                });
    }

    public UserDetails loadByEmail(String email) {
        return userRepository.findUserByEmail(email)
                .map(AuthUserDetails::new)
                .orElseThrow(() -> new UsernameNotFoundException("Unknown email"));
    }
}
