package com.vuln;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.encrypt.TextEncryptor;
import org.springframework.web.bind.annotation.*;

import java.util.*;

@RestController
@RequestMapping("/api")
public class CryptoController {

    @Autowired
    private TextEncryptor queryableEncryptor;

    @Autowired
    private TextEncryptor secureEncryptor;

    @Autowired
    private BCryptPasswordEncoder bCryptPasswordEncoder;

    @GetMapping("/health")
    public Map<String, String> health() {
        Map<String, String> r = new HashMap<>();
        r.put("status", "healthy");
        r.put("cve", "CVE-2020-5408");
        r.put("vulnerability", "Null IV in queryable text encryptor");
        return r;
    }

    /**
     * VULNERABLE: Encrypt using queryableText encryptor (null IV - deterministic)
     */
    @PostMapping("/encrypt")
    public Map<String, Object> encrypt(@RequestParam String plaintext) {
        Map<String, Object> r = new HashMap<>();
        // Encrypt same text 3 times - all results will be identical (null IV)
        String enc1 = queryableEncryptor.encrypt(plaintext);
        String enc2 = queryableEncryptor.encrypt(plaintext);
        String enc3 = queryableEncryptor.encrypt(plaintext);
        r.put("plaintext", plaintext);
        r.put("ciphertext_1", enc1);
        r.put("ciphertext_2", enc2);
        r.put("ciphertext_3", enc3);
        r.put("all_identical", enc1.equals(enc2) && enc2.equals(enc3));
        r.put("encryptor_type", "queryableText (NULL IV - VULNERABLE)");
        return r;
    }

    /**
     * Decrypt using queryableText encryptor
     */
    @PostMapping("/decrypt")
    public Map<String, Object> decrypt(@RequestParam String ciphertext) {
        Map<String, Object> r = new HashMap<>();
        try {
            String decrypted = queryableEncryptor.decrypt(ciphertext);
            r.put("ciphertext", ciphertext);
            r.put("plaintext", decrypted);
            r.put("success", true);
        } catch (Exception e) {
            r.put("ciphertext", ciphertext);
            r.put("error", e.getMessage());
            r.put("success", false);
        }
        return r;
    }

    /**
     * SECURE: Encrypt using text encryptor (random IV - non-deterministic)
     */
    @PostMapping("/encrypt-secure")
    public Map<String, Object> encryptSecure(@RequestParam String plaintext) {
        Map<String, Object> r = new HashMap<>();
        String enc1 = secureEncryptor.encrypt(plaintext);
        String enc2 = secureEncryptor.encrypt(plaintext);
        String enc3 = secureEncryptor.encrypt(plaintext);
        r.put("plaintext", plaintext);
        r.put("ciphertext_1", enc1);
        r.put("ciphertext_2", enc2);
        r.put("ciphertext_3", enc3);
        r.put("all_identical", enc1.equals(enc2) && enc2.equals(enc3));
        r.put("encryptor_type", "text (RANDOM IV - SECURE)");
        return r;
    }

    /**
     * Build dictionary: encrypt multiple known plaintexts
     */
    @PostMapping("/build-dictionary")
    public Map<String, Object> buildDictionary(@RequestBody List<String> words) {
        Map<String, Object> r = new HashMap<>();
        Map<String, String> dictionary = new LinkedHashMap<>();
        for (String word : words) {
            dictionary.put(word, queryableEncryptor.encrypt(word));
        }
        r.put("dictionary", dictionary);
        r.put("count", dictionary.size());
        r.put("note", "All encryptions deterministic due to null IV - enables dictionary attack");
        return r;
    }

    /**
     * Dictionary attack: given ciphertext, find matching plaintext from dictionary
     */
    @PostMapping("/dictionary-attack")
    public Map<String, Object> dictionaryAttack(
            @RequestParam String targetCiphertext,
            @RequestBody List<String> candidateWords) {
        Map<String, Object> r = new HashMap<>();
        r.put("target_ciphertext", targetCiphertext);
        String found = null;
        int attempts = 0;
        for (String word : candidateWords) {
            attempts++;
            String enc = queryableEncryptor.encrypt(word);
            if (enc.equals(targetCiphertext)) {
                found = word;
                break;
            }
        }
        r.put("recovered_plaintext", found);
        r.put("attempts", attempts);
        r.put("attack_successful", found != null);
        return r;
    }

    /**
     * BCryptPasswordEncoder.encode - xlsx function coverage
     */
    @PostMapping("/bcrypt-encode")
    public Map<String, Object> bcryptEncode(@RequestParam String password) {
        Map<String, Object> r = new HashMap<>();
        String h1 = bCryptPasswordEncoder.encode(password);
        String h2 = bCryptPasswordEncoder.encode(password);
        r.put("password", password);
        r.put("hash_1", h1);
        r.put("hash_2", h2);
        r.put("hashes_different", !h1.equals(h2));
        r.put("function", "BCryptPasswordEncoder.encode()");
        return r;
    }

    /**
     * BCryptPasswordEncoder.matches - xlsx function coverage
     */
    @PostMapping("/bcrypt-matches")
    public Map<String, Object> bcryptMatches(
            @RequestParam String password,
            @RequestParam String hash) {
        Map<String, Object> r = new HashMap<>();
        boolean matches = bCryptPasswordEncoder.matches(password, hash);
        r.put("password", password);
        r.put("hash", hash);
        r.put("matches", matches);
        r.put("function", "BCryptPasswordEncoder.matches()");
        return r;
    }

    /**
     * Demo endpoint: full vulnerability demonstration
     */
    @GetMapping("/demo")
    public Map<String, Object> demo() {
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("cve", "CVE-2020-5408");
        r.put("description", "Encryptors.queryableText() uses null IV with AES-CBC");

        // Demonstrate deterministic encryption
        String secret = "credit_card_4111111111111111";
        Map<String, Object> vuln = new LinkedHashMap<>();
        vuln.put("plaintext", secret);
        vuln.put("enc_attempt_1", queryableEncryptor.encrypt(secret));
        vuln.put("enc_attempt_2", queryableEncryptor.encrypt(secret));
        vuln.put("deterministic", true);
        r.put("vulnerable_encryptor", vuln);

        Map<String, Object> secure = new LinkedHashMap<>();
        secure.put("plaintext", secret);
        secure.put("enc_attempt_1", secureEncryptor.encrypt(secret));
        secure.put("enc_attempt_2", secureEncryptor.encrypt(secret));
        secure.put("deterministic", false);
        r.put("secure_encryptor", secure);

        r.put("impact", "Attacker with ciphertext access can build dictionary to reverse encryption");
        return r;
    }
}
