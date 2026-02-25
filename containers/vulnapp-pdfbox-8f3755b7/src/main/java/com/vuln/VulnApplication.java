package com.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class VulnApplication {
    public static void main(String[] args) {
        System.out.println("[VULN] Starting PDFBox DoS Demo");
        System.out.println("[VULN] Package: pdfbox 2.0.11");
        System.out.println("[VULN] CVE-2018-11797: DoS via COSArray.toFloatArray()");
        SpringApplication.run(VulnApplication.class, args);
    }
}
