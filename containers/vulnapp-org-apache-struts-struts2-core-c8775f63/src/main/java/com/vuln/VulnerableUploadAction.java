package com.vuln;

import com.opensymphony.xwork2.ActionSupport;
import org.apache.struts2.ServletActionContext;
import org.apache.commons.io.FileUtils;

import java.io.File;
import java.io.IOException;
import java.util.UUID;

/**
 * Vulnerable file upload action demonstrating CVE-2023-41835
 * 
 * Vulnerability: When multipart field exceeds maxStringLength,
 * uploaded files remain in temp directory causing disk exhaustion.
 * 
 * Attack vector: Send multipart requests with:
 * 1. Large text field exceeding maxStringLength (triggers rejection)
 * 2. File upload (remains in temp directory after rejection)
 * 
 * Expected behavior: Repeated requests fill disk with orphaned files
 */
public class VulnerableUploadAction extends ActionSupport {
    
    private File upload;
    private String uploadFileName;
    private String uploadContentType;
    private String description;
    private String largeField;
    
    /**
     * Execute upload action
     * Struts will process multipart request before this method
     * If largeField exceeds maxStringLength, request fails but files persist
     */
    @Override
    public String execute() throws Exception {
        System.out.println("[VULN] Processing upload request");
        System.out.println("[VULN] Upload file: " + uploadFileName);
        System.out.println("[VULN] Description: " + (description != null ? description : "null"));
        System.out.println("[VULN] Large field length: " + (largeField != null ? largeField.length() : 0));
        
        // Check if file was uploaded
        if (upload != null) {
            // Simulate processing
            String uploadDir = ServletActionContext.getServletContext().getRealPath("/") + "uploads";
            File uploadDirFile = new File(uploadDir);
            if (!uploadDirFile.exists()) {
                uploadDirFile.mkdirs();
            }
            
            // Save file with unique name
            String savedFileName = UUID.randomUUID().toString() + "_" + uploadFileName;
            File destFile = new File(uploadDir, savedFileName);
            
            try {
                FileUtils.copyFile(upload, destFile);
                System.out.println("[VULN] File saved to: " + destFile.getAbsolutePath());
                addActionMessage("File uploaded successfully: " + uploadFileName);
                return SUCCESS;
            } catch (IOException e) {
                System.err.println("[VULN] Error saving file: " + e.getMessage());
                addActionError("Failed to save file: " + e.getMessage());
                return ERROR;
            }
        } else {
            System.out.println("[VULN] No file uploaded or upload field is null");
            addActionError("No file uploaded");
            return ERROR;
        }
    }
    
    /**
     * Health check endpoint
     */
    public String health() {
        return SUCCESS;
    }
    
    // Getters and setters for Struts file upload
    public File getUpload() {
        return upload;
    }
    
    public void setUpload(File upload) {
        this.upload = upload;
    }
    
    public String getUploadFileName() {
        return uploadFileName;
    }
    
    public void setUploadFileName(String uploadFileName) {
        this.uploadFileName = uploadFileName;
    }
    
    public String getUploadContentType() {
        return uploadContentType;
    }
    
    public void setUploadContentType(String uploadContentType) {
        this.uploadContentType = uploadContentType;
    }
    
    public String getDescription() {
        return description;
    }
    
    public void setDescription(String description) {
        this.description = description;
    }
    
    public String getLargeField() {
        return largeField;
    }
    
    public void setLargeField(String largeField) {
        this.largeField = largeField;
    }
}
