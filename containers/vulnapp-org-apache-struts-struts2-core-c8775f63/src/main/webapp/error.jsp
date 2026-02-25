<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="s" uri="/struts-tags" %>
<html>
<head>
    <title>Upload Error</title>
</head>
<body>
    <h1>Upload Error</h1>
    <s:if test="hasActionErrors()">
        <div style="color: red;">
            <s:actionerror/>
        </div>
    </s:if>
    <p>The upload failed. This may be due to:</p>
    <ul>
        <li>Field value exceeding maxStringLength (256 bytes)</li>
        <li>Total request size exceeding maxSize</li>
        <li>Invalid file type</li>
    </ul>
    <p><strong>Note:</strong> If largeField exceeded maxStringLength, uploaded files may remain in /tmp/struts-upload/</p>
    <p><a href="/">Return to Home</a></p>
</body>
</html>
