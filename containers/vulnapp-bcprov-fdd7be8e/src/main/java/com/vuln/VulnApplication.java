package com.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import java.security.Security;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

@SpringBootApplication
public class VulnApplication {
    public static void main(String[] args) {
        Security.addProvider(new BouncyCastleProvider());
        System.out.println("[VULN] Starting BouncyCastle AES Side-Channel Demo");
        System.out.println("[VULN] Package: bcprov-jdk15on 1.55");
        System.out.println("[VULN] CVE-2016-1000339: AESFastEngine cache-timing");
        System.out.println("[VULN] BC Provider registered: " + Security.getProvider("BC").getInfo());
        SpringApplication.run(VulnApplication.class, args);
    }
}
