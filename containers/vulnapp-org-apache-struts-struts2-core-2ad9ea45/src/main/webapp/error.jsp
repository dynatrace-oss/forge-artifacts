<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="s" uri="/struts-tags" %>
<!DOCTYPE html>
<html>
<head>
    <title>Upload Error</title>
</head>
<body>
    <h1>File Upload Failed</h1>
    <s:if test="hasActionErrors()">
        <div style="color: red;">
            <s:actionerror/>
        </div>
    </s:if>
    <p><a href="/">Back to home</a></p>
</body>
</html>
