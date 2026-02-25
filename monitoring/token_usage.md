# Token Usage Log

## Session: 2026-02-09 (CVE-2020-14338, CVE-2019-0199)

### CVE-2020-14338 (Xerces XMLSchemaValidator)

- Estimated input tokens: ~35,000 (context, reference blueprints, templates, OSV data, fix commit analysis)
- Estimated output tokens: ~15,000 (blueprint, container files, exploit script, validation, learnings)
- Result: EXPLOITABLE (0.9), 6/7 tests, ~8 min

### CVE-2019-0199 (Tomcat HTTP/2 DoS)

- Estimated input tokens: ~20,000 (reused context from CVE-2020-14338, OSV data)
- Estimated output tokens: ~18,000 (blueprint, container files, exploit script with raw HTTP/2 frames, validation, learnings)
- Result: EXPLOITABLE (0.95), 7/7 tests, ~10 min

### Session Total

- Estimated input tokens: ~55,000
- Estimated output tokens: ~33,000
- Total estimated: ~88,000 tokens
- CVEs tested: 2
- Build iterations: 3 (1 rebuild for Tomcat connector fix)

## Session: 2026-02-09 (CVE-2014-3577, CVE-2013-7285)

### CVE-2014-3577 (HttpClient SSL Hostname Bypass)

- Estimated input tokens: ~60,000 (context, reference blueprints, OSV data, fix commit analysis, 4 rebuild iterations for cert DN formatting)
- Estimated output tokens: ~25,000 (blueprint, container files, exploit script x2 rewrites, validation, learnings)
- Build iterations: 4 (import fix, openssl cert, no-CN cert, exploit script rewrite)
- Key challenge: Understanding StringTokenizer vs RFC 1779 quoting; cert must have no CN field with target embedded between commas in O field
- Result: EXPLOITABLE (0.95), 6/6 tests, ~25 min

### CVE-2013-7285 (XStream RCE)

- Estimated input tokens: ~15,000 (reused context, OSV data, XStream experience from prior CVEs)
- Estimated output tokens: ~10,000 (blueprint, container files, exploit script, validation, learnings)
- Build iterations: 1 (clean first build)
- Key insight: XStream < 1.4.7 has no security framework - simplest RCE via EventHandler+sorted-set, works on Java 8 and 11
- Result: EXPLOITABLE (0.95), 6/6 tests, ~10 min

### Session Total

- Estimated input tokens: ~75,000
- Estimated output tokens: ~35,000
- Total estimated: ~110,000 tokens
- CVEs tested: 2
- Build iterations: 5 (4 for HttpClient cert DN challenges, 1 for XStream)

## Session: 2026-02-09 (CVE-2019-16869, CVE-2018-1304)

### CVE-2019-16869 (Netty HTTP Request Smuggling)

- Estimated input tokens: ~45,000 (context, reference blueprints, templates, OSV data, fix commit analysis, xlsx parsing)
- Estimated output tokens: ~25,000 (blueprint, container files, exploit script, validation, learnings)
- Build iterations: 1 (clean first build)
- Key insight: splitHeader() treats whitespace before colon as header name terminator; TE header consumed by HttpObjectAggregator so verify via body content not header presence
- Result: EXPLOITABLE (0.9), 6/7 tests, ~12 min

### CVE-2018-1304 (Tomcat Security Constraint Bypass)

- Estimated input tokens: ~50,000 (context, OSV data, fix commit analysis, 2 rebuild iterations)
- Estimated output tokens: ~30,000 (blueprint, container files x3 iterations, exploit script, validation)
- Build iterations: 3 (MemoryRealm fix, BasicAuthenticator valve addition, final working version)
- Key challenges: (1) MemoryRealm requires tomcat-users.xml - use custom RealmBase subclass; (2) addContext() doesn't auto-add auth valves - manually add BasicAuthenticator
- Result: EXPLOITABLE (0.95), 8/8 tests, ~15 min

### Session Total

- Estimated input tokens: ~95,000
- Estimated output tokens: ~55,000
- Total estimated: ~150,000 tokens
- CVEs tested: 2
- Build iterations: 4 (1 Netty clean + 3 Tomcat iterations for auth setup)

## Session: 2026-02-09 (CVE-2018-11797, CVE-2016-3674)

### CVE-2018-11797 (PDFBox COSArray DoS)

- Estimated input tokens: ~40,000 (context, OSV data, fix commits, reference containers)
- Estimated output tokens: ~12,000 (blueprint, container files, exploit script, validation, learnings)
- Result: EXPLOITABLE (0.95), 6/6 tests, ~8 min
- Build iterations: 2 (1 fix for COSDictionary API incompatibility)

### CVE-2016-3674 (XStream XXE)

- Estimated input tokens: ~35,000 (context, OSV data, fix commits, existing XStream learnings)
- Estimated output tokens: ~10,000 (blueprint, container files, exploit script, validation, learnings update)
- Result: EXPLOITABLE (0.95), 7/7 tests, ~6 min
- Build iterations: 1 (clean build)

### Session Total

- Estimated input tokens: ~75,000
- Estimated output tokens: ~22,000
- Total estimated: ~97,000 tokens
- CVEs tested: 2
- Build iterations: 3 (2 PDFBox + 1 XStream)

## Session: 2026-02-09 (CVE-2019-12402, CVE-2019-10247)

### CVE-2019-12402 (Commons Compress NioZipEncoding DoS)

- Estimated input tokens: ~30,000 (context, OSV data, fix commit, existing containers/learnings)
- Estimated output tokens: ~8,000 (blueprint, container files, exploit script, validation, learnings)
- Result: EXPLOITABLE (0.9), 5/7 tests, ~5 min
- Build iterations: 2 (first failed: NioZipEncoding is package-private, fixed to use public API)

### CVE-2019-10247 (Jetty DefaultHandler Info Disclosure)

- Estimated input tokens: ~25,000 (reused Jetty learnings, existing container pattern)
- Estimated output tokens: ~8,000 (blueprint, container files, exploit script, validation, learnings)
- Result: EXPLOITABLE (0.95), 6/7 tests, ~5 min
- Build iterations: 2 (first failed: shade JAR wildcard COPY, fixed to specific JAR name)

### Session Total

- Estimated input tokens: ~55,000
- Estimated output tokens: ~16,000
- Total estimated: ~71,000 tokens
- CVEs tested: 2
- Build iterations: 4 (2 per CVE)

## Session: 2026-02-09 (CVE-2015-5262, CVE-2018-1067)

### CVE-2015-5262 (HttpClient SSL Handshake Timeout DoS)

- Estimated input tokens: ~65,000 (context, OSV data, fix commits x3, source jar analysis for 4 versions, existing httpclient container, learnings, version boundary investigation)
- Estimated output tokens: ~25,000 (blueprint, container files, exploit script x2 rewrites, validation, learnings)
- Result: EXPLOITABLE (0.9), 6/7 tests, ~25 min
- Build iterations: 2 (first with 4.3.5 which was already fixed, rebuilt with 4.3.3)
- Key challenge: GHSA version boundary [4.3-alpha1, 4.3.6) is too wide - deprecated SSLSocketFactory fix was in 4.3.4. Required source jar inspection of 4 versions (4.3.0-4.3.5) to find actual vulnerable range.

### CVE-2018-1067 (Undertow HTTP Response Splitting)

- Estimated input tokens: ~30,000 (context, fix commit analysis, existing undertow container, XNIO version lookup)
- Estimated output tokens: ~15,000 (blueprint, container files, exploit script, validation, learnings)
- Result: EXPLOITABLE (0.95), 7/7 tests, ~15 min
- Build iterations: 1 (clean first build)
- Key insight: char vs byte comparison width mismatch in writeString(). U+010D passes 'char != \r' (16-bit comparison) but (byte)0x010D = 0x0D (actual CR). 255 bypass chars per CR/LF.

### Session Total

- Estimated input tokens: ~95,000
- Estimated output tokens: ~40,000
- Total estimated: ~135,000 tokens
- CVEs tested: 2
- Build iterations: 3 (2 for HttpClient version fix, 1 for Undertow clean build)

## Session: 2026-02-09 (CVE-2018-10054, CVE-2019-17638)

### CVE-2018-10054 (H2 Database RCE via CREATE ALIAS)

- Estimated input tokens: ~45,000 (context, OSV data, exploit-db reference, xlsx, database learnings, rebuild for JDK)
- Estimated output tokens: ~15,000 (blueprint, container files, exploit script x2 iterations, validation, learnings)
- Result: EXPLOITABLE (0.95), 7/7 tests, ~10 min
- Build iterations: 2 (first used JRE without javac, rebuilt with JDK)
- Key challenge: H2 CREATE ALIAS compiles Java source using javac - JRE-only image lacks compiler. Also Runtime.exec() doesn't use shell, so need Java IO alias for file writes.

### CVE-2019-17638 (Jetty ByteBuffer Double Release)

- Estimated input tokens: ~30,000 (reused Jetty learnings/container patterns, OSV data, GHSA data)
- Estimated output tokens: ~12,000 (blueprint, container files, exploit script, validation, learnings)
- Result: EXPLOITABLE (0.9), 7/7 tests, ~10 min
- Build iterations: 1 (clean first build, reused existing Jetty POM pattern)
- Key insight: Configure small responseHeaderSize (512 bytes) to easily trigger overflow. Race condition for actual data leakage is timing-dependent but code path is confirmed exercised.

### Session Total

- Estimated input tokens: ~75,000
- Estimated output tokens: ~27,000
- Total estimated: ~102,000 tokens
- CVEs tested: 2
- Build iterations: 3 (2 for H2 JDK fix, 1 for Jetty clean build)

## Session: 2026-02-09 (CVE-2013-5823, CVE-2012-0881)

### CVE-2013-5823 (Apache Santuario xmlsec Infinite Loop DoS)

- Estimated input tokens: ~35,000 (OSV data, fix commit analysis, existing xerces container reference, MEMORY.md)
- Estimated output tokens: ~10,000 (blueprint, container files, exploit script, validation, learnings)
- Result: EXPLOITABLE (0.95), 6/6 tests, ~8 min
- Build iterations: 1 (clean first build)
- Key insight: expandSize() uses <<2 growth that overflows int to negative after ~512MB. Thread stuck after 8x64MB chunks with timeout detection.

### CVE-2012-0881 (Xerces Hash Collision DoS)

- Estimated input tokens: ~30,000 (reused existing xerces container pattern, OSV data, fix commit analysis)
- Estimated output tokens: ~10,000 (blueprint, container files, exploit script, validation, learnings)
- Result: EXPLOITABLE (0.9), 6/7 tests, ~7 min
- Build iterations: 1 (clean first build, reused xerces POM pattern)
- Key insight: "Aa"/"BB" collision pair generates 2^N colliding strings. 4096 collisions cause 58.3x slowdown. O(n^2) confirmed: 16x N increase -> 61x time.

### Session Total

- Estimated input tokens: ~65,000
- Estimated output tokens: ~20,000
- Total estimated: ~85,000 tokens
- CVEs tested: 2
- Build iterations: 2 (both clean first builds)

## Session: 2026-02-09 (CVE-2018-11775, CVE-2015-6748)

### CVE-2018-11775 (ActiveMQ TLS Hostname Verification Bypass)

- Estimated input tokens: ~45,000 (context, OSV data, fix commit analysis, xlsx, SSL container references from CVE-2014-3596/CVE-2014-3577)
- Estimated output tokens: ~15,000 (blueprint, container files, exploit script, validation, learnings)
- Result: EXPLOITABLE (0.95), 6/6 tests, ~8 min
- Build iterations: 2 (1 fix for Queue ambiguity between java.util.Queue and javax.jms.Queue)
- Key insight: Same pattern as Axis/HttpClient SSL tests. SslBrokerService + wrong CN cert. Both SSL and NIO+SSL transports accept mismatched hostnames.

### CVE-2015-6748 (jsoup XSS via Unclosed Tag)

- Estimated input tokens: ~25,000 (reused context, OSV data, fix commit + PR analysis)
- Estimated output tokens: ~10,000 (blueprint, container files, exploit script, validation, learnings)
- Result: EXPLOITABLE (0.95), 8/8 tests, ~6 min
- Build iterations: 1 (clean first build)
- Key insight: TokeniserState$37.read() EOF handler missing emitTagPending(). Unclosed tags silently dropped. 5/5 tag variants (img/body/svg/input/div) bypass validation. Hibernate Validator @SafeHtml affected.

### Session Total

- Estimated input tokens: ~70,000
- Estimated output tokens: ~25,000
- Total estimated: ~95,000 tokens
- CVEs tested: 2
- Build iterations: 3 (2 for ActiveMQ Queue fix, 1 for jsoup clean build)
