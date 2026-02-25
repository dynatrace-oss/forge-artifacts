package com.vuln;

import org.springframework.web.bind.annotation.*;
import org.springframework.http.ResponseEntity;
import org.springframework.http.MediaType;
import javax.validation.Validator;
import javax.validation.ConstraintViolation;
import javax.validation.ConstraintValidator;
import javax.validation.ConstraintValidatorContext;
import javax.validation.Constraint;
import javax.validation.Payload;
import javax.validation.constraints.*;
import java.lang.annotation.*;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Controller exposing CVE-2020-10693 vulnerability
 * Hibernate Validator EL Expression Injection via Parser Bypass
 *
 * The TokenCollector parser has a state machine bug:
 * - $ transitions to ELState
 * - \ in ELState creates EscapedState(previousState=ELState)
 * - After escape char, returns to ELState (BUG: should return to MessageState)
 * - { in ELState starts EL expression evaluation
 * - Result: $\A{1+1} is parsed as ${1+1} and evaluated by EL engine
 *
 * The exploit requires buildConstraintViolationWithTemplate() with
 * user input concatenated into the message template.
 */
@RestController
public class VulnerableController {

    private final Validator validator;

    public VulnerableController(Validator validator) {
        this.validator = validator;
        System.out.println("[VULN] VulnerableController initialized with Hibernate Validator");
    }

    @GetMapping("/")
    public ResponseEntity<String> health() {
        return ResponseEntity.ok("Hibernate Validator EL Injection Demo - CVE-2020-10693");
    }

    @GetMapping("/api/health")
    public ResponseEntity<String> apiHealth() {
        return ResponseEntity.ok("{\"status\":\"healthy\",\"cve\":\"CVE-2020-10693\",\"vulnerable\":true,\"version\":\"6.1.2.Final\"}");
    }

    /**
     * VULNERABLE: Custom ConstraintValidator that concatenates user input
     * into the message template via buildConstraintViolationWithTemplate().
     *
     * The developer "escapes" ${} but $\A{} bypasses the escape.
     * The EL engine then evaluates the expression.
     *
     * Payloads:
     * - $\A{1+1} -> evaluates to 2
     * - $\A{'test'.toUpperCase()} -> evaluates to TEST
     * - $\A{validatedValue.class.name} -> leaks class info
     */
    @PostMapping(value = "/vulnerable/validate",
                 consumes = MediaType.APPLICATION_JSON_VALUE,
                 produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<String> validateInput(@RequestBody ELInjectionRequest request) {
        try {
            System.out.println("[VULN] Received validation request");
            String input = request.getUserInput();
            System.out.println("[VULN] User input: " + (input != null ? input.substring(0, Math.min(200, input.length())) : "null"));

            Set<ConstraintViolation<ELInjectionRequest>> violations = validator.validate(request);

            if (violations.isEmpty()) {
                return ResponseEntity.ok("{\"success\":true,\"message\":\"Validation passed\"}");
            }

            String errors = violations.stream()
                .map(v -> v.getMessage())
                .collect(Collectors.joining(", "));

            System.out.println("[VULN] Validation message: " + errors);

            // Check if EL was evaluated (e.g., $\A{1+1} became 2)
            boolean elEvaluated = false;
            if (input != null && input.contains("$\\A{")) {
                // If the original payload contained $\A{...} but the message doesn't, EL was evaluated
                elEvaluated = !errors.contains("$\\A{") && !errors.contains("$\\\\A{");
            }

            return ResponseEntity.badRequest()
                .body("{\"success\":false,\"errors\":\"" + escapeJson(errors) +
                      "\",\"original_input\":\"" + escapeJson(input) +
                      "\",\"el_evaluated\":" + elEvaluated + "}");

        } catch (Exception e) {
            System.err.println("[VULN] Error: " + e.getClass().getName() + ": " + e.getMessage());
            e.printStackTrace();

            String errorMsg = e.getMessage() != null ? e.getMessage() : "Unknown error";

            if (errorMsg.contains("EL") || errorMsg.contains("javax.el") ||
                errorMsg.contains("Expression") || errorMsg.contains("PropertyNotFound")) {
                return ResponseEntity.status(500)
                    .body("{\"error\":\"el_triggered\",\"cve\":\"CVE-2020-10693\"," +
                          "\"message\":\"EL expression evaluation attempted - vulnerability confirmed!\"," +
                          "\"details\":\"" + escapeJson(errorMsg.substring(0, Math.min(500, errorMsg.length()))) + "\"}");
            }

            return ResponseEntity.status(500)
                .body("{\"error\":\"" + e.getClass().getSimpleName() +
                      "\",\"message\":\"" + escapeJson(errorMsg.substring(0, Math.min(200, errorMsg.length()))) + "\"}");
        }
    }

    @GetMapping("/config")
    public ResponseEntity<String> checkConfig() {
        try {
            String validatorClass = validator.getClass().getName();
            boolean isHibernate = validatorClass.contains("hibernate");

            String version = "unknown";
            try {
                version = org.hibernate.validator.HibernateValidator.class.getPackage().getImplementationVersion();
                if (version == null) version = "6.1.2.Final (expected)";
            } catch (Exception e) {
                version = "6.1.2.Final (expected)";
            }

            return ResponseEntity.ok("{\"validatorClass\":\"" + validatorClass +
                "\",\"isHibernateValidator\":" + isHibernate +
                ",\"version\":\"" + version +
                "\",\"vulnerable\":true}");
        } catch (Exception e) {
            return ResponseEntity.ok("{\"error\":\"" + e.getMessage() + "\"}");
        }
    }

    private String escapeJson(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"")
                .replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t");
    }
}

/**
 * Request DTO with custom validator that concatenates user input
 * into the constraint violation message template.
 *
 * This is the EXACT pattern from the fix PR test case (HV-1774):
 * buildConstraintViolationWithTemplate("Value '" + escape(input) + "' is invalid")
 */
@ELInjectionCheck
class ELInjectionRequest {

    private String userInput;

    public String getUserInput() { return userInput; }
    public void setUserInput(String userInput) { this.userInput = userInput; }
}

/**
 * Custom constraint annotation that triggers the vulnerable code path.
 */
@Target({ElementType.TYPE})
@Retention(RetentionPolicy.RUNTIME)
@Constraint(validatedBy = ELInjectionCheckValidator.class)
@interface ELInjectionCheck {
    String message() default "Validation failed";
    Class<?>[] groups() default {};
    Class<? extends Payload>[] payload() default {};
}

/**
 * Custom ConstraintValidator that demonstrates CVE-2020-10693.
 *
 * The key vulnerability pattern:
 * 1. Developer receives user input
 * 2. Developer "escapes" ${} patterns (replaces ${ with {)
 * 3. Developer concatenates escaped input into message template
 *    via buildConstraintViolationWithTemplate()
 * 4. Hibernate Validator's TokenCollector parser evaluates the template
 * 5. $\A{expression} bypasses the ${} escape because $ followed by
 *    backslash puts parser in EscapedState, but returns to ELState
 *    (instead of MessageState), so the subsequent { starts EL evaluation
 *
 * On vulnerable version (< 6.1.5.Final):
 *   Input: $\A{1+1} -> Escaped: $\A{1+1} (bypass!) -> Message: "Value '2' is invalid"
 * On fixed version (>= 6.1.5.Final):
 *   Input: $\A{1+1} -> Escaped: $\A{1+1} -> Message: "Value '$\A{1+1}' is invalid"
 */
class ELInjectionCheckValidator implements ConstraintValidator<ELInjectionCheck, ELInjectionRequest> {

    @Override
    public boolean isValid(ELInjectionRequest request, ConstraintValidatorContext context) {
        if (request == null || request.getUserInput() == null || request.getUserInput().isEmpty()) {
            return true;
        }

        String userInput = request.getUserInput();

        // Developer's "escape" mitigation - replace ${ and $${ etc. with {
        // This is the standard recommendation to prevent EL injection
        String escaped = escape(userInput);

        System.out.println("[VULN] Original input: " + userInput);
        System.out.println("[VULN] After escape: " + escaped);

        // Disable the default violation message
        context.disableDefaultConstraintViolation();

        // VULNERABLE: Concatenate escaped user input into message template
        // Even though ${} is escaped, $\A{} bypasses the escape
        // The message interpolation processor will evaluate $\A{expr} as EL
        context.buildConstraintViolationWithTemplate(
            "Value '" + escaped + "' is invalid"
        ).addConstraintViolation();

        System.out.println("[VULN] Built violation template: Value '" + escaped + "' is invalid");

        // Always return false to trigger the violation
        return false;
    }

    /**
     * Standard developer escape function.
     * Replaces one or more $ followed by { with just {.
     * This blocks ${expr} but NOT $\A{expr} (the CVE-2020-10693 bypass).
     */
    private String escape(String value) {
        return value.replaceAll("\\$+\\{", "{");
    }
}
