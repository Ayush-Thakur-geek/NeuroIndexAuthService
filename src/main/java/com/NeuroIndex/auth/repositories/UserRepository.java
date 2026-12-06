package com.NeuroIndex.auth.repositories;

import com.NeuroIndex.entity.models.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;
import java.util.List;

@Repository
public interface UserRepository extends JpaRepository<User, Long> {

    List<User> findTop2ByUsername(String username);

    Optional<User> findUserByEmail(String email);

}
