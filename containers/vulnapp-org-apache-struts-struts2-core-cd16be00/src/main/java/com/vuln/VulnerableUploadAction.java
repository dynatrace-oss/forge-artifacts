package com.vuln;

import com.opensymphony.xwork2.ActionSupport;
import org.apache.struts2.ServletActionContext;
import org.apache.commons.io.FileUtils;

import java.io.File;
import java.io.IOException;
import java.util.UUID;
import java.util.List;
import java.util.ArrayList;

/**
 * Vulnerable file upload action demonstrating CVE-2023-34149 (S2-063)
 * 
 * Vulnerability: Not properly checking list bounds when processing multipart requests.
 * Struts loads all text fields into memory as Strings without bounds checking.
 * 
 * Attack vector: Send multipart request with:
 * 1. Large list parameter with many items
 * 2. Large text field(s) approaching JVM heap size
 * 3. Multiple large text fields to exhaust memory
 * 4. Trigger OOM condition causing DoS
 * 
 * Expected behavior: Application crashes with OutOfMemoryError
 */
public class VulnerableUploadAction extends ActionSupport {
    
    private File upload;
    private String uploadFileName;
    private String uploadContentType;
    private String description;
    private List<String> items;
    private String textField1;
    private String textField2;
    private String textField3;
    
    /**
     * Execute upload action
     * Vulnerable: All text fields and list items loaded into memory without size checks
     */
    @Override
    public String execute() throws Exception {
        System.out.println("[VULN-S2-063] Processing multipart upload request");
        System.out.println("[VULN-S2-063] Upload file: " + uploadFileName);
        System.out.println("[VULN-S2-063] Description length: " + (description != null ? description.length() : 0));
        System.out.println("[VULN-S2-063] Items count: " + (items != null ? items.size() : 0));
        System.out.println("[VULN-S2-063] TextField1 length: " + (textField1 != null ? textField1.length() : 0));
        System.out.println("[VULN-S2-063] TextField2 length: " + (textField2 != null ? textField2.length() : 0));
        System.out.println("[VULN-S2-063] TextField3 length: " + (textField3 != null ? textField3.length() : 0));
        
        // Calculate total memory used by text fields
        long totalTextSize = 0;
        if (description != null) totalTextSize += description.length();
        if (textField1 != null) totalTextSize += textField1.length();
        if (textField2 != null) totalTextSize += textField2.length();
        if (textField3 != null) totalTextSize += textField3.length();
        
        // Calculate list items size
        if (items != null) {
            for (String item : items) {
                if (item != null) {
                    totalTextSize += item.length();
                }
            }
        }
        
        System.out.println("[VULN-S2-063] Total text field size: " + (totalTextSize / 1024 / 1024) + " MB");
        
        // Memory info
        Runtime runtime = Runtime.getRuntime();
        long usedMemory = (runtime.totalMemory() - runtime.freeMemory()) / 1024 / 1024;
        long maxMemory = runtime.maxMemory() / 1024 / 1024;
        System.out.println("[VULN-S2-063] Memory: " + usedMemory + " MB used / " + maxMemory + " MB max");
        
        // Process file upload if present
        if (upload != null) {
            String uploadDir = ServletActionContext.getServletContext().getRealPath("/") + "uploads";
            File uploadDirFile = new File(uploadDir);
            if (!uploadDirFile.exists()) {
                uploadDirFile.mkdirs();
            }
            
            String savedFileName = UUID.randomUUID().toString() + "_" + uploadFileName;
            File destFile = new File(uploadDir, savedFileName);
            
            try {
                FileUtils.copyFile(upload, destFile);
                System.out.println("[VULN-S2-063] File saved to: " + destFile.getAbsolutePath());
                addActionMessage("File uploaded successfully: " + uploadFileName);
                return SUCCESS;
            } catch (IOException e) {
                System.err.println("[VULN-S2-063] Error saving file: " + e.getMessage());
                addActionError("Failed to save file: " + e.getMessage());
                return ERROR;
            } catch (OutOfMemoryError e) {
                System.err.println("[VULN-S2-063] OUT OF MEMORY ERROR!");
                e.printStackTrace();
                addActionError("Out of memory error: " + e.getMessage());
                return ERROR;
            }
        } else {
            // No file, just processing text fields
            addActionMessage("Text fields and list items processed successfully");
            return SUCCESS;
        }
    }
    
    /**
     * Health check endpoint
     */
    public String health() {
        return SUCCESS;
    }
    
    // Getters and setters
    public File getUpload() { return upload; }
    public void setUpload(File upload) { this.upload = upload; }
    
    public String getUploadFileName() { return uploadFileName; }
    public void setUploadFileName(String uploadFileName) { this.uploadFileName = uploadFileName; }
    
    public String getUploadContentType() { return uploadContentType; }
    public void setUploadContentType(String uploadContentType) { this.uploadContentType = uploadContentType; }
    
    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }
    
    public List<String> getItems() { return items; }
    public void setItems(List<String> items) { this.items = items; }
    
    public String getTextField1() { return textField1; }
    public void setTextField1(String textField1) { this.textField1 = textField1; }
    
    public String getTextField2() { return textField2; }
    public void setTextField2(String textField2) { this.textField2 = textField2; }
    
    public String getTextField3() { return textField3; }
    public void setTextField3(String textField3) { this.textField3 = textField3; }
}