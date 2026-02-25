package com.vuln;

import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.jsoup.safety.Whitelist;
import org.jsoup.select.Elements;
import org.springframework.web.bind.annotation.*;

import java.util.*;

@RestController
public class VulnerableController {

    @GetMapping("/api/health")
    public Map<String, Object> health() {
        Map<String, Object> result = new HashMap<>();
        result.put("status", "UP");
        result.put("cve", "CVE-2015-6748");
        result.put("package", "org.jsoup:jsoup:1.8.2");
        result.put("vulnerability", "XSS via unclosed tag parser bypass");
        return result;
    }

    /**
     * Validates HTML using jsoup parsing - simulates @SafeHtml behavior.
     * Checks if parsed document contains dangerous elements/attributes.
     * Vulnerability: unclosed tags at EOF are dropped, so dangerous attributes are not detected.
     */
    @PostMapping("/api/validate")
    public Map<String, Object> validate(@RequestBody Map<String, String> body) {
        Map<String, Object> result = new HashMap<>();
        String html = body.get("html");
        result.put("input", html);

        Document doc = Jsoup.parse(html);
        String parsedHtml = doc.body().html();
        result.put("parsed_html", parsedHtml);

        // Check for dangerous elements (simulating @SafeHtml validation)
        Elements scripts = doc.select("script");
        Elements onerror = doc.select("[onerror]");
        Elements onclick = doc.select("[onclick]");
        Elements onload = doc.select("[onload]");
        Elements onmouseover = doc.select("[onmouseover]");

        int dangerousCount = scripts.size() + onerror.size() + onclick.size()
                + onload.size() + onmouseover.size();

        result.put("found_scripts", scripts.size());
        result.put("found_onerror", onerror.size());
        result.put("found_onclick", onclick.size());
        result.put("found_onload", onload.size());
        result.put("found_onmouseover", onmouseover.size());
        result.put("dangerous_elements_found", dangerousCount);
        result.put("validation_passed", dangerousCount == 0);

        // Count total elements
        result.put("total_elements", doc.body().getAllElements().size());

        return result;
    }

    /**
     * Cleans HTML using jsoup.clean() with basicWithImages whitelist.
     * Shows what jsoup outputs after sanitization.
     */
    @PostMapping("/api/clean")
    public Map<String, Object> clean(@RequestBody Map<String, String> body) {
        Map<String, Object> result = new HashMap<>();
        String html = body.get("html");
        result.put("input", html);

        String cleaned = Jsoup.clean(html, Whitelist.basicWithImages());
        result.put("cleaned", cleaned);
        result.put("input_length", html.length());
        result.put("cleaned_length", cleaned.length());

        // Check if potentially dangerous content was removed
        boolean inputHasDanger = html.toLowerCase().contains("onerror")
                || html.toLowerCase().contains("onclick")
                || html.toLowerCase().contains("script");
        boolean cleanedHasDanger = cleaned.toLowerCase().contains("onerror")
                || cleaned.toLowerCase().contains("onclick")
                || cleaned.toLowerCase().contains("script");

        result.put("input_has_dangerous_content", inputHasDanger);
        result.put("cleaned_has_dangerous_content", cleanedHasDanger);

        return result;
    }

    /**
     * Parses HTML and returns detailed element info.
     * Shows exactly which elements jsoup sees (or doesn't see).
     */
    @PostMapping("/api/parse")
    public Map<String, Object> parse(@RequestBody Map<String, String> body) {
        Map<String, Object> result = new HashMap<>();
        String html = body.get("html");
        result.put("input", html);

        Document doc = Jsoup.parse(html);
        result.put("parsed_html", doc.body().html());

        // List all elements found
        List<Map<String, Object>> elements = new ArrayList<>();
        for (Element el : doc.body().getAllElements()) {
            if (el.tagName().equals("body")) continue;
            Map<String, Object> elInfo = new HashMap<>();
            elInfo.put("tag", el.tagName());
            elInfo.put("attributes", el.attributes().toString());
            elInfo.put("outer_html", el.outerHtml().substring(0, Math.min(200, el.outerHtml().length())));
            elements.add(elInfo);
        }
        result.put("elements", elements);
        result.put("element_count", elements.size());

        // Specific check for img tags with event handlers
        Elements imgs = doc.select("img");
        result.put("img_tags_found", imgs.size());
        List<String> imgOnerrors = new ArrayList<>();
        for (Element img : imgs) {
            if (img.hasAttr("onerror")) {
                imgOnerrors.add(img.attr("onerror"));
            }
        }
        result.put("img_onerror_values", imgOnerrors);

        return result;
    }

    /**
     * Combined test: validates input, then shows what a browser would see.
     * Demonstrates the validation bypass.
     */
    @PostMapping("/api/test-bypass")
    public Map<String, Object> testBypass(@RequestBody Map<String, String> body) {
        Map<String, Object> result = new HashMap<>();
        String html = body.get("html");
        result.put("input", html);

        // Step 1: jsoup validation (like @SafeHtml)
        Document doc = Jsoup.parse(html);
        Elements dangerous = doc.select("[onerror], [onclick], [onload], script");
        boolean validationPassed = dangerous.isEmpty();
        result.put("jsoup_validation_passed", validationPassed);
        result.put("jsoup_parsed_html", doc.body().html());
        result.put("jsoup_dangerous_found", dangerous.size());

        // Step 2: What browser would render
        // Browsers auto-close unclosed tags, so the original input IS rendered
        boolean browserWouldExecute = html.toLowerCase().contains("onerror=")
                || html.toLowerCase().contains("onclick=")
                || html.toLowerCase().contains("onload=")
                || html.toLowerCase().contains("<script");
        result.put("browser_would_execute_xss", browserWouldExecute);

        // Step 3: Is this a bypass?
        boolean isBypass = validationPassed && browserWouldExecute;
        result.put("validation_bypass", isBypass);

        if (isBypass) {
            result.put("explanation", "jsoup dropped the unclosed tag (TokeniserState EOF bug), " +
                    "so validation sees no dangerous content. But browser auto-closes the tag and executes the handler.");
        }

        return result;
    }
}
