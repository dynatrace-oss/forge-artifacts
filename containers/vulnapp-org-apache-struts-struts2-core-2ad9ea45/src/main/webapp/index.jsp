<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<!DOCTYPE html>
<html>
<head>
    <title>Struts File Upload Vulnerability Demo</title>
</head>
<body>
    <h1>CVE-2024-53677 - Struts File Upload Path Traversal</h1>
    <p>This application demonstrates the file upload path traversal vulnerability in Apache Struts 2.</p>

    <h2>File Upload Form</h2>
    <form action="vulnerable.action" method="post" enctype="multipart/form-data">
        <label>Select file:</label>
        <input type="file" name="upload" /><br/><br/>
        <input type="submit" value="Upload" />
    </form>

    <hr/>
    <p><strong>CVE:</strong> CVE-2024-53677 (GHSA-43mq-6xmg-29vm)</p>
    <p><strong>Package:</strong> org.apache.struts:struts2-core:6.3.0</p>
    <p><strong>Vulnerability:</strong> Path Traversal via uploadFileName parameter (S2-067)</p>
</body>
</html>
