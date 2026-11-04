# Java framework hints (s4 deep-dive)

*Modified from [visa/visa-vulnerability-agentic-harness](https://github.com/visa/visa-vulnerability-agentic-harness) (Apache License 2.0, Copyright 2026 Visa, Inc.). See NOTICE for details.*

Framework-specific detection blocks for Java chunks. Point a Java chunk's agent at a block, by this
file's absolute path and the block's heading, **only when that chunk's source matches the block's
markers**, instead of appending the block to its brief — this keeps the brief small on chunks the
framework doesn't touch, and adds the framework's characteristic bug classes on chunks it does. A
chunk can match more than one block (e.g. Spring + JPA); point it at all that match. If a chunk
matches none, use the generic s4 quality bar alone.

These are additive to — not a replacement for — the quality-bar / exclusion-rules / self-verification
text in `stage-prompts.md`.

---

## Spring / Spring Boot
**Apply when the chunk contains:** `org.springframework`, `@SpringBootApplication`, `@RestController`,
`@Controller`, or `@Autowired`.

- Missing authz: @RequestMapping/@GetMapping/@PostMapping handlers WITHOUT a matching
  @PreAuthorize/@Secured/@RolesAllowed — or service methods called from multiple controllers where
  only some callers check authz.
- Mass assignment: @ModelAttribute / @RequestBody bound directly to a JPA @Entity (caller can set
  id, role, isAdmin, tenantId, ownerId).
- SpEL injection: user input inside @Value("#{...}"), @Query("... ?#{...}"), @PreAuthorize("...
  #param ..."), SpelExpressionParser.parseExpression(x).
- SSRF: RestTemplate / WebClient / RestClient .getForObject/exchange where the URL or
  UriComponentsBuilder host is request-derived.
- Actuator exposure: management.endpoints.web.exposure.include=* or env, heapdump, jolokia, gateway
  exposed without auth.
- Path traversal: ResourceUtils.getFile / ClassPathResource / ResourceLoader.getResource on request
  input.
- Request-scoped state on singletons: @Autowired @Component holding mutable fields written from
  handler threads (cross-request bleed).
- @Transactional on private/final/self-invoked methods (silently no-op → partial writes survive on
  exception).

---

## JAX-RS / Jakarta REST
**Apply when the chunk contains:** `javax.ws.rs`, `jakarta.ws.rs`, `@Path`, `@Produces`,
`io.quarkus`, or `io.micronaut`.

- @Path methods without a ContainerRequestFilter / @RolesAllowed guard.
- @PathParam/@QueryParam flowing into File, exec, or query without validation.
- @Consumes(APPLICATION_XML) hitting a JAXB unmarshaller with DTDs enabled.
- Providers (MessageBodyReader) that deserialize arbitrary types.

---

## JPA / Hibernate
**Apply when the chunk contains:** `javax.persistence`, `jakarta.persistence`, `org.hibernate`,
`EntityManager`, `@Entity`, or `@Repository`.

- em.createQuery("... " + x) / createNativeQuery with string concat (JPQL/HQL injection — parameters
  via setParameter only).
- Spring Data @Query(nativeQuery=true, value="..."+...) or SpEL ?#{} on input.
- findById(request.id) without owner/tenant check before update/delete (IDOR).
- @Formula / @Where with concatenated input.

---

## MyBatis
**Apply when the chunk contains:** `org.apache.ibatis`, `org.mybatis`, `@Mapper`, or `<mapper`.

- ${param} (text substitution → SQLi) vs #{param} (bind) in mapper XML and @Select/@Update
  annotations — every ${} on a request-derived value is SQLi.
- <if>/<foreach> building ORDER BY / column names from input.

---

## Struts 2
**Apply when the chunk contains:** `org.apache.struts`, `com.opensymphony.xwork`, `struts.xml`, or
`ActionSupport`.

- OGNL evaluation on request params (forced double evaluation, %{...} in results,
  redirect:/redirectAction: with ${}) — historic RCE class.
- ParametersInterceptor reaching setters on the Action that mutate auth state.

---

## Servlet (raw)
**Apply when the chunk contains:** `javax.servlet`, `jakarta.servlet`, `HttpServlet`, `doGet(`, or
`doPost(`.

- request.getParameter/getHeader flowing unencoded into response.getWriter().print (reflected XSS)
  or into File/Runtime/SQL.
- getRequestDispatcher(param).forward / include (LFI via JSP path).
- response.sendRedirect(request.getParameter(...)) (open redirect).

---

## Android
**Apply when the chunk contains:** `android.`, `androidx.`, `AndroidManifest`, `ContentProvider`, or
`BroadcastReceiver`.

- Exported Activity/Service/Receiver/Provider (android:exported="true" or intent-filter present)
  without permission gate — intent injection.
- WebView: setJavaScriptEnabled(true) + addJavascriptInterface, or loadUrl/loadData on Intent extras.
- ContentProvider.openFile with caller-supplied Uri (path traversal).
- PendingIntent without FLAG_IMMUTABLE; implicit Intents carrying extras.
