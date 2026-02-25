package com.vuln;

import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.cos.COSArray;
import org.apache.pdfbox.cos.COSBase;
import org.apache.pdfbox.cos.COSName;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.io.ByteArrayInputStream;
import java.util.*;

@RestController
public class VulnerableController {

    @GetMapping("/api/health")
    public Map<String, Object> health() {
        Map<String, Object> resp = new HashMap<>();
        resp.put("status", "healthy");
        resp.put("cve", "CVE-2018-11797");
        resp.put("package", "pdfbox:2.0.11");
        resp.put("vulnerable", true);
        return resp;
    }

    /**
     * Vulnerable endpoint: parses PDF and accesses COSArray.toFloatArray().
     * CVE-2018-11797: toFloatArray() blindly casts elements to COSNumber,
     * causing ClassCastException on non-numeric elements in arrays like MediaBox.
     */
    @PostMapping("/vulnerable/parse")
    public Map<String, Object> parsePdf(@RequestParam("file") MultipartFile file) {
        Map<String, Object> resp = new HashMap<>();
        long startTime = System.currentTimeMillis();

        try {
            byte[] pdfBytes = file.getBytes();
            resp.put("file_size", pdfBytes.length);
            System.out.println("[VULN] Parsing PDF, size: " + pdfBytes.length);

            PDDocument doc = PDDocument.load(new ByteArrayInputStream(pdfBytes));
            int pageCount = doc.getNumberOfPages();
            resp.put("page_count", pageCount);

            List<Map<String, Object>> pageInfos = new ArrayList<>();
            for (int i = 0; i < pageCount; i++) {
                PDPage page = doc.getPage(i);
                Map<String, Object> pageInfo = new HashMap<>();
                pageInfo.put("page_num", i);

                // This triggers COSArray.toFloatArray() via PDRectangle
                PDRectangle mediaBox = page.getMediaBox();
                if (mediaBox != null) {
                    // toFloatArray() is called internally by PDRectangle
                    pageInfo.put("mediabox", String.format("[%.1f, %.1f, %.1f, %.1f]",
                        mediaBox.getLowerLeftX(), mediaBox.getLowerLeftY(),
                        mediaBox.getUpperRightX(), mediaBox.getUpperRightY()));
                }

                // Also try CropBox which uses toFloatArray
                try {
                    PDRectangle cropBox = page.getCropBox();
                    if (cropBox != null) {
                        pageInfo.put("cropbox", String.format("[%.1f, %.1f, %.1f, %.1f]",
                            cropBox.getLowerLeftX(), cropBox.getLowerLeftY(),
                            cropBox.getUpperRightX(), cropBox.getUpperRightY()));
                    }
                } catch (Exception e) {
                    pageInfo.put("cropbox_error", e.getClass().getName() + ": " + e.getMessage());
                }

                pageInfos.add(pageInfo);
            }

            resp.put("pages", pageInfos);
            resp.put("success", true);
            doc.close();

        } catch (Exception e) {
            System.out.println("[VULN] Error: " + e.getClass().getName() + ": " + e.getMessage());
            e.printStackTrace();
            resp.put("success", false);
            resp.put("error", e.getClass().getName());
            resp.put("error_message", e.getMessage());

            StringBuilder trace = new StringBuilder();
            for (StackTraceElement ste : e.getStackTrace()) {
                String cls = ste.getClassName();
                if (cls.contains("pdfbox") || cls.contains("COSArray")) {
                    trace.append(ste.toString()).append("\n");
                }
            }
            resp.put("stack_trace_summary", trace.toString());
        }

        resp.put("duration_ms", System.currentTimeMillis() - startTime);
        return resp;
    }

    /**
     * Direct COSArray test - creates array with mixed types and calls toFloatArray().
     */
    @GetMapping("/vulnerable/directTest")
    public Map<String, Object> testDirectToFloatArray() {
        Map<String, Object> resp = new HashMap<>();
        try {
            // Create a COSArray with a non-COSNumber element
            COSArray array = new COSArray();
            array.add(new org.apache.pdfbox.cos.COSFloat(0f));
            array.add(new org.apache.pdfbox.cos.COSFloat(0f));
            array.add(new org.apache.pdfbox.cos.COSString("not_a_number"));
            array.add(new org.apache.pdfbox.cos.COSFloat(792f));

            System.out.println("[VULN] Calling toFloatArray() on array with COSString element");
            // This calls the vulnerable toFloatArray() method
            float[] result = array.toFloatArray();
            resp.put("success", true);
            resp.put("array_size", result.length);
            resp.put("values", Arrays.toString(result));
        } catch (ClassCastException e) {
            System.out.println("[VULN] ClassCastException in toFloatArray(): " + e.getMessage());
            resp.put("success", false);
            resp.put("error", "ClassCastException");
            resp.put("error_message", e.getMessage());
            resp.put("vulnerable", true);
        } catch (Exception e) {
            resp.put("success", false);
            resp.put("error", e.getClass().getName());
            resp.put("error_message", e.getMessage());
        }
        return resp;
    }
}
