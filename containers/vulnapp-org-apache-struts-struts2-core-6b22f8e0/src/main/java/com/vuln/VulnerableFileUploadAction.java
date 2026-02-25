package com.vuln;

import com.opensymphony.xwork2.ActionSupport;
import org.apache.struts2.ServletActionContext;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;

public class VulnerableFileUploadAction extends ActionSupport {
    private File upload;
    private String uploadFileName;
    private String uploadContentType;

    // Upload directory in web root
    private static final String UPLOAD_DIR = "/uploads";

    public String execute() {
        try {
            // Get the real path for uploads directory
            String uploadPath = ServletActionContext.getServletContext().getRealPath(UPLOAD_DIR);
            File uploadDir = new File(uploadPath);
            if (!uploadDir.exists()) {
                uploadDir.mkdirs();
            }

            if (upload != null && uploadFileName != null) {
                // VULNERABLE: Direct use of uploadFileName without sanitization
                // Allows path traversal via ../../../etc/passwd patterns
                File destFile = new File(uploadDir, uploadFileName);

                // Log the upload attempt
                System.out.println("[VULN] Uploading file: " + uploadFileName);
                System.out.println("[VULN] Destination path: " + destFile.getAbsolutePath());

                // Copy uploaded file to destination
                try (InputStream in = new FileInputStream(upload);
                     OutputStream out = new FileOutputStream(destFile)) {
                    byte[] buffer = new byte[1024];
                    int length;
                    while ((length = in.read(buffer)) > 0) {
                        out.write(buffer, 0, length);
                    }
                }

                addActionMessage("File uploaded successfully: " + uploadFileName);
                System.out.println("[VULN] File saved to: " + destFile.getAbsolutePath());
                return SUCCESS;
            } else {
                addActionError("No file uploaded");
                return ERROR;
            }
        } catch (Exception e) {
            e.printStackTrace();
            addActionError("Upload failed: " + e.getMessage());
            return ERROR;
        }
    }

    // Health check endpoint
    public String health() {
        addActionMessage("OK");
        return SUCCESS;
    }

    // Getters and setters required by Struts file upload interceptor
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
}
