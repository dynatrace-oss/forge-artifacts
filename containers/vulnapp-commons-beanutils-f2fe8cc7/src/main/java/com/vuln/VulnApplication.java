package com.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class VulnApplication {
    public static void main(String[] args) {
        System.out.println("[VULN] Starting Commons BeanUtils ClassLoader Access Demo");
        System.out.println("[VULN] Package: commons-beanutils 1.9.3");
        System.out.println("[VULN] CVE-2019-10086: SuppressPropertiesBeanIntrospector not default");
        System.out.println("[VULN] Vulnerability: class.classLoader property traversal allowed");
        SpringApplication.run(VulnApplication.class, args);
    }
}
