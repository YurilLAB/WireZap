/*
 * WireZap and its related class files.
 *
 * WireZap is YurilLAB's fork of ZAP, an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 The WireZap Development Team
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.zaproxy.zap.extension.adaptivespider.crawl;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.nullValue;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.links;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.page;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.typed;

import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/**
 * The attack surface an API definition describes (review of 19 December 2026): an operation that is
 * not a GET is built with the request the definition describes (every parameter, the body from its
 * schema and examples). A read-only crawl never calls it and records it, so that someone can
 * authorise it and the active scanner can test it; since 20 December 2026 a crawl that sends
 * changes sends it as it submits a posted form, under the same classes and allowlist. A GET is
 * asked with its optional parameters too.
 */
class AdaptiveSpiderApiSurfaceUnitTest extends CrawlTestBase {

    /** The default: changes are recorded, not sent. */
    private CrawlConfig.Builder readOnly() {
        return config().actionPolicy(ActionPolicy.DEFAULT);
    }

    private static FixtureSite api(String spec) {
        return new FixtureSite()
                .route("site.test/", r -> page("Home", links("/openapi.json")))
                .route("site.test/openapi.json", r -> typed("application/json", spec))
                .prefix("site.test/api/", r -> typed("application/json", "{\"ok\":true}"));
    }

    private static Evidence.Observed observedAt(Crawler c, String methodAndUrl) {
        return c.getEvidence().getObserved().stream()
                .filter(o -> (o.method() + " " + o.url()).equals(methodAndUrl))
                .findFirst()
                .orElseThrow(
                        () ->
                                new AssertionError(
                                        "not observed: "
                                                + methodAndUrl
                                                + " in "
                                                + c.getEvidence().getObserved()));
    }

    private static List<FixtureSite.Request> nonGets(FixtureSite site) {
        return site.requests().stream()
                .filter(r -> !"GET".equals(r.method))
                .collect(Collectors.toList());
    }

    private static final String USERS =
            "{\"openapi\":\"3.0.3\",\"paths\":{"
                    + "\"/api/users\":{\"post\":{\"operationId\":\"createUser\","
                    + "\"parameters\":[{\"name\":\"notify\",\"in\":\"query\",\"schema\":{\"type\":\"boolean\"}}],"
                    + "\"requestBody\":{\"content\":{\"application/json\":{\"schema\":{\"$ref\":\"#/components/schemas/User\"}}}}}},"
                    + "\"/api/users/{id}\":{"
                    + "\"parameters\":[{\"$ref\":\"#/components/parameters/UserId\"}],"
                    + "\"put\":{\"requestBody\":{\"content\":{\"application/x-www-form-urlencoded\":{\"schema\":{"
                    + "\"type\":\"object\",\"properties\":{\"name\":{\"type\":\"string\"},\"age\":{\"type\":\"integer\"}}}}}}},"
                    + "\"patch\":{\"requestBody\":{\"content\":{\"application/json\":{\"example\":{\"name\":\"Ada\"}}}}},"
                    + "\"delete\":{}}},"
                    + "\"components\":{"
                    + "\"parameters\":{\"UserId\":{\"name\":\"id\",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"integer\",\"example\":7}}},"
                    + "\"schemas\":{"
                    + "\"User\":{\"type\":\"object\",\"properties\":{"
                    + "\"id\":{\"type\":\"integer\",\"readOnly\":true},"
                    + "\"name\":{\"type\":\"string\"},"
                    + "\"email\":{\"type\":\"string\",\"format\":\"email\"},"
                    + "\"role\":{\"type\":\"string\",\"enum\":[\"member\",\"admin\"]},"
                    + "\"tags\":{\"type\":\"array\",\"items\":{\"type\":\"string\"}},"
                    + "\"address\":{\"$ref\":\"#/components/schemas/Address\"},"
                    + "\"manager\":{\"$ref\":\"#/components/schemas/User\"}}},"
                    + "\"Address\":{\"type\":\"object\",\"properties\":{\"city\":{\"type\":\"string\",\"default\":\"Aarhus\"}}}}}}";

    @Test
    void anOperationThatIsNotAGetIsRecordedWithTheRequestItsDefinitionDescribes() {
        FixtureSite site = api(USERS);
        Crawler c = crawl(site, HOST + "/", readOnly());
        // Never called by a read-only crawl.
        assertThat(nonGets(site), is(empty()));
        Evidence.Observed create = observedAt(c, "POST http://site.test/api/users?notify=true");
        assertThat(create.contentType(), is("application/json"));
        // The server's own field (readOnly) is left out; a schema that names itself (the
        // manager is a User) ends there.
        assertThat(
                create.body(),
                is(
                        "{\"address\":{\"city\":\"Aarhus\"},\"email\":\"wz1000@example.com\","
                                + "\"name\":\"test\",\"role\":\"member\",\"tags\":[\"test\"]}"));
        assertThat(create.riskClass(), is(RiskClass.CHANGE.name()));
        assertThat(create.form(), is(false));
        Evidence.Observed update = observedAt(c, "PUT http://site.test/api/users/7");
        assertThat(update.contentType(), is("application/x-www-form-urlencoded"));
        assertThat(update.body(), is("age=1&name=test"));
        assertThat(update.riskClass(), is(RiskClass.CHANGE.name()));
        Evidence.Observed patch = observedAt(c, "PATCH http://site.test/api/users/7");
        assertThat(patch.body(), is("{\"name\":\"Ada\"}"));
        Evidence.Observed delete = observedAt(c, "DELETE http://site.test/api/users/7");
        assertThat(delete.riskClass(), is(RiskClass.DESTRUCTIVE.name()));
        assertThat(delete.contentType(), is(""));
        assertThat(delete.body(), is(""));
        // Still listed where it was found, as before.
        assertThat(
                nodes(c, "guest").stream()
                        .filter(n -> !n.verified())
                        .map(n -> n.method() + " " + n.url() + " " + n.reason())
                        .collect(Collectors.toList()),
                hasItem(
                        "POST http://site.test/api/users?notify=true api operation not called (POST)"));
        assertThat(
                c.getEvidence().getSkippedActions().stream()
                        .map(s -> s.method() + " " + s.url() + " " + s.riskClass())
                        .collect(Collectors.toList()),
                hasItem("DELETE http://site.test/api/users/7 DESTRUCTIVE"));
    }

    @Test
    void anAuthorisedOperationIsSentAsRecordedAndOnlyOfTheClassesNamed() {
        FixtureSite site = api(USERS);
        Crawler c = crawl(site, HOST + "/", readOnly());
        List<Evidence.Authorised> outcomes = c.sendObserved(EnumSet.of(RiskClass.CHANGE), Set.of());
        assertThat(
                outcomes.stream().map(Evidence.Authorised::sent).collect(Collectors.toList()),
                contains(true, true, true));
        List<FixtureSite.Request> sent = nonGets(site);
        assertThat(
                sent.stream().map(FixtureSite.Request::toString).collect(Collectors.toList()),
                contains(
                        "POST site.test/api/users?notify=true",
                        "PATCH site.test/api/users/7",
                        "PUT site.test/api/users/7"));
        assertThat(sent.get(0).headers.get("content-type"), is("application/json"));
        assertThat(sent.get(0).body, containsString("\"email\":\"wz1000@example.com\""));
        assertThat(sent.get(1).body, is("{\"name\":\"Ada\"}"));
        assertThat(
                sent.get(2).headers.get("content-type"), is("application/x-www-form-urlencoded"));
        assertThat(sent.get(2).body, is("age=1&name=test"));
        // The DELETE takes its own class.
        Evidence.Observed delete = observedAt(c, "DELETE http://site.test/api/users/7");
        assertThat(c.getEvidence().getAuthorised(delete.id()), is(nullValue()));
        Evidence.Authorised deleted =
                c.sendObserved(EnumSet.of(RiskClass.DESTRUCTIVE), Set.of(delete.id())).get(0);
        assertThat(deleted.outcome(), is("sent"));
        FixtureSite.Request last = nonGets(site).get(3);
        assertThat(last.toString(), is("DELETE site.test/api/users/7"));
        assertThat(last.body, is(""));
        assertThat(last.headers.get("content-type"), is(nullValue()));
    }

    @Test
    void anOperationNamedForADangerousActionKeepsItsClass() {
        FixtureSite site =
                api(
                        "{\"openapi\":\"3.0.0\",\"paths\":{"
                                + "\"/api/session/logout\":{\"post\":{\"operationId\":\"logout\"}},"
                                + "\"/api/orders/pay\":{\"post\":{\"summary\":\"Pay now\","
                                + "\"requestBody\":{\"content\":{\"application/json\":{\"schema\":{\"type\":\"object\","
                                + "\"properties\":{\"card_number\":{\"type\":\"string\"}}}}}}}},"
                                + "\"/api/things\":{\"post\":{\"requestBody\":{\"content\":{\"application/json\":{\"schema\":{"
                                + "\"type\":\"object\",\"properties\":{\"password\":{\"type\":\"string\",\"format\":\"password\"},"
                                + "\"secret_token\":{\"type\":\"string\",\"example\":\"s3cr3t-value-123\"}}}}}}}}}}");
        Crawler c = crawl(site, HOST + "/", readOnly());
        assertThat(
                observedAt(c, "POST http://site.test/api/session/logout").riskClass(),
                is(RiskClass.END_SESSION.name()));
        assertThat(
                observedAt(c, "POST http://site.test/api/orders/pay").riskClass(),
                is(RiskClass.PAYMENT.name()));
        // No password is filled, and what names a secret is masked in the record.
        Evidence.Observed things = observedAt(c, "POST http://site.test/api/things");
        assertThat(things.body(), containsString("\"password\":\"\""));
        assertThat(things.body(), not(containsString("s3cr3t-value-123")));
        assertThat(nonGets(site), is(empty()));
        // Authorising changes sends neither the sign-out nor the payment; what is sent carries
        // the definition's own value, not the mask.
        List<Evidence.Authorised> outcomes = c.sendObserved(EnumSet.of(RiskClass.CHANGE), Set.of());
        assertThat(
                outcomes.stream().map(Evidence.Authorised::id).collect(Collectors.toList()),
                contains(things.id()));
        assertThat(
                nonGets(site).stream()
                        .map(FixtureSite.Request::toString)
                        .collect(Collectors.toList()),
                contains("POST site.test/api/things"));
        assertThat(
                nonGets(site).get(0).body,
                is("{\"password\":\"\",\"secret_token\":\"s3cr3t-value-123\"}"));
    }

    @Test
    void aSwagger2OperationIsBuiltFromItsBodyOrFormParameters() {
        FixtureSite site =
                api(
                        "{\"swagger\":\"2.0\",\"basePath\":\"/api\",\"consumes\":[\"application/json\"],\"paths\":{"
                                + "\"/pets\":{\"post\":{\"parameters\":[{\"in\":\"body\",\"name\":\"pet\",\"schema\":{\"$ref\":\"#/definitions/Pet\"}}]}},"
                                + "\"/pets/{petId}\":{\"post\":{\"consumes\":[\"application/x-www-form-urlencoded\"],\"parameters\":["
                                + "{\"in\":\"path\",\"name\":\"petId\",\"required\":true,\"type\":\"integer\"},"
                                + "{\"in\":\"formData\",\"name\":\"status\",\"type\":\"string\",\"enum\":[\"sold\"]},"
                                + "{\"in\":\"formData\",\"name\":\"note\",\"type\":\"string\"}]}},"
                                + "\"/pets/{petId}/photo\":{\"post\":{\"consumes\":[\"multipart/form-data\"],\"parameters\":["
                                + "{\"in\":\"path\",\"name\":\"petId\",\"required\":true,\"type\":\"integer\"},"
                                + "{\"in\":\"formData\",\"name\":\"caption\",\"type\":\"string\"},"
                                + "{\"in\":\"formData\",\"name\":\"file\",\"type\":\"file\"}]}}},"
                                + "\"definitions\":{\"Pet\":{\"type\":\"object\",\"properties\":{"
                                + "\"name\":{\"type\":\"string\",\"example\":\"Rex\"},\"age\":{\"type\":\"integer\"}}}}}");
        Crawler c = crawl(site, HOST + "/", readOnly());
        Evidence.Observed pet = observedAt(c, "POST http://site.test/api/pets");
        assertThat(pet.contentType(), is("application/json"));
        assertThat(pet.body(), is("{\"age\":1,\"name\":\"Rex\"}"));
        Evidence.Observed status = observedAt(c, "POST http://site.test/api/pets/1");
        assertThat(status.contentType(), is("application/x-www-form-urlencoded"));
        assertThat(status.body(), is("status=sold&note=test"));
        Evidence.Observed photo = observedAt(c, "POST http://site.test/api/pets/1/photo");
        assertThat(
                photo.contentType(),
                is("multipart/form-data; boundary=" + OpenApiSample.MULTIPART_BOUNDARY));
        assertThat(
                photo.body(),
                is(
                        "--"
                                + OpenApiSample.MULTIPART_BOUNDARY
                                + "\r\nContent-Disposition: form-data; name=\"caption\"\r\n\r\ntest\r\n--"
                                + OpenApiSample.MULTIPART_BOUNDARY
                                + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"test.txt\"\r\n"
                                + "Content-Type: text/plain\r\n\r\ntest\r\n--"
                                + OpenApiSample.MULTIPART_BOUNDARY
                                + "--\r\n"));
        assertThat(nonGets(site), is(empty()));
    }

    @Test
    void aGetOperationIsAskedWithItsOptionalParametersToo() {
        FixtureSite site =
                api(
                        "{\"openapi\":\"3.0.0\",\"paths\":{\"/api/items\":{\"get\":{\"parameters\":["
                                + "{\"name\":\"category\",\"in\":\"query\",\"required\":true,\"example\":\"R&D dept\"},"
                                + "{\"name\":\"limit\",\"in\":\"query\",\"schema\":{\"type\":\"integer\",\"default\":20}},"
                                + "{\"name\":\"sort\",\"in\":\"query\",\"schema\":{\"type\":\"string\",\"enum\":[\"name\",\"date\"]}},"
                                + "{\"name\":\"X-Trace\",\"in\":\"header\",\"schema\":{\"type\":\"string\"}}]}},"
                                + "\"/api/ping\":{\"get\":{}}}}");
        crawl(site, HOST + "/", config());
        List<String> arrived = site.arrivals();
        // The value is one value: its & does not start another parameter.
        assertThat(arrived, hasItem("GET http://site.test/api/items?category=R%26D%20dept"));
        assertThat(
                arrived,
                hasItem("GET http://site.test/api/items?category=R%26D%20dept&limit=20&sort=name"));
        assertThat(site.count("GET http://site.test/api/ping"), is(1L));
    }

    @Test
    void anOperationWhoseBodyCannotBeBuiltIsOnlyListed() {
        FixtureSite site =
                api(
                        "{\"openapi\":\"3.0.0\",\"paths\":{"
                                + "\"/api/import\":{\"post\":{\"requestBody\":{\"content\":{\"application/octet-stream\":{\"schema\":{\"type\":\"string\",\"format\":\"binary\"}}}}}},"
                                + "\"/api/echo\":{\"post\":{\"requestBody\":{\"content\":{\"text/plain\":{\"example\":\"hello\"}}}}},"
                                + "\"/api/check\":{\"head\":{}}}}");
        Crawler c = crawl(site, HOST + "/", readOnly());
        List<String> observed =
                c.getEvidence().getObserved().stream()
                        .map(
                                o ->
                                        o.method()
                                                + " "
                                                + o.url()
                                                + " "
                                                + o.contentType()
                                                + " "
                                                + o.body())
                        .collect(Collectors.toList());
        assertThat(observed, contains("POST http://site.test/api/echo text/plain hello"));
        List<String> notes =
                nodes(c, "guest").stream()
                        .filter(n -> !n.verified())
                        .map(n -> n.method() + " " + n.url())
                        .collect(Collectors.toList());
        assertThat(notes, hasItem("POST http://site.test/api/import"));
        assertThat(notes, hasItem("HEAD http://site.test/api/check"));
        assertThat(nonGets(site), is(empty()));
    }

    @Test
    void aCrawlThatSendsChangesSendsAnApiWriteWithTheBodyItsDefinitionDescribes() {
        FixtureSite site = api(USERS);
        Crawler c = crawl(site, HOST + "/", config());
        List<FixtureSite.Request> sent = nonGets(site);
        assertThat(
                sent.stream()
                        .map(FixtureSite.Request::toString)
                        .sorted()
                        .collect(Collectors.toList()),
                contains(
                        "PATCH site.test/api/users/7",
                        "POST site.test/api/users?notify=true",
                        "PUT site.test/api/users/7"));
        FixtureSite.Request create = requestTo(sent, "POST site.test/api/users?notify=true");
        assertThat(create.headers.get("content-type"), is("application/json"));
        assertThat(
                create.body,
                is(
                        "{\"address\":{\"city\":\"Aarhus\"},\"email\":\"wz1000@example.com\","
                                + "\"name\":\"test\",\"role\":\"member\",\"tags\":[\"test\"]}"));
        FixtureSite.Request update = requestTo(sent, "PUT site.test/api/users/7");
        assertThat(update.headers.get("content-type"), is("application/x-www-form-urlencoded"));
        assertThat(update.body, is("age=1&name=test"));
        assertThat(requestTo(sent, "PATCH site.test/api/users/7").body, is("{\"name\":\"Ada\"}"));
        // What was sent is crawled, not left for someone to authorise; the DELETE still is.
        assertThat(
                c.getEvidence().getObserved().stream()
                        .map(o -> o.method() + " " + o.url() + " " + o.riskClass())
                        .collect(Collectors.toList()),
                contains("DELETE http://site.test/api/users/7 DESTRUCTIVE"));
        assertThat(
                nodes(c, "guest").stream()
                        .filter(Evidence.Node::verified)
                        .map(n -> n.method() + " " + n.url())
                        .collect(Collectors.toList()),
                hasItem("POST http://site.test/api/users?notify=true"));
        assertThat(
                nodes(c, "guest").stream()
                        .filter(n -> !n.verified())
                        .map(n -> n.method() + " " + n.url())
                        .collect(Collectors.toList()),
                not(hasItem("POST http://site.test/api/users?notify=true")));
    }

    @Test
    void aCrawlThatSendsChangesNeverSendsAnOperationOfAClassItNeverSends() {
        FixtureSite site =
                api(
                        "{\"openapi\":\"3.0.0\",\"paths\":{"
                                + "\"/api/session/logout\":{\"post\":{\"operationId\":\"logout\"}},"
                                + "\"/api/orders/pay\":{\"post\":{\"summary\":\"Pay now\","
                                + "\"requestBody\":{\"content\":{\"application/json\":{\"schema\":{\"type\":\"object\","
                                + "\"properties\":{\"card_number\":{\"type\":\"string\"}}}}}}}},"
                                + "\"/api/notes\":{\"post\":{\"requestBody\":{\"content\":{\"application/json\":{\"schema\":{"
                                + "\"type\":\"object\",\"properties\":{\"text\":{\"type\":\"string\"}}}}}}},"
                                + "\"delete\":{\"operationId\":\"purgeNotes\"}},"
                                + "\"/api/notes/clear\":{\"post\":{\"operationId\":\"removeAllNotes\"}}}}");
        Crawler c = crawl(site, HOST + "/", config());
        assertThat(
                nonGets(site).stream()
                        .map(FixtureSite.Request::toString)
                        .collect(Collectors.toList()),
                contains("POST site.test/api/notes"));
        assertThat(
                c.getEvidence().getObserved().stream()
                        .map(o -> o.method() + " " + o.url() + " " + o.riskClass())
                        .sorted()
                        .collect(Collectors.toList()),
                contains(
                        "DELETE http://site.test/api/notes DESTRUCTIVE",
                        "POST http://site.test/api/notes/clear DESTRUCTIVE",
                        "POST http://site.test/api/orders/pay PAYMENT",
                        "POST http://site.test/api/session/logout END_SESSION"));
    }

    @Test
    void theChangeAllowlistLimitsTheApiWritesACrawlSends() {
        FixtureSite site =
                api(
                        "{\"openapi\":\"3.0.0\",\"paths\":{"
                                + "\"/api/notes\":{\"post\":{\"requestBody\":{\"content\":{\"application/json\":{"
                                + "\"example\":{\"text\":\"hi\"}}}}}},"
                                + "\"/api/tags\":{\"post\":{\"requestBody\":{\"content\":{\"application/json\":{"
                                + "\"example\":{\"tag\":\"x\"}}}}}}}}");
        Crawler c =
                crawl(
                        site,
                        HOST + "/",
                        config().actionPolicy(
                                        ActionPolicy.of(
                                                ActionPolicy.Mode.READ_AND_CHANGE,
                                                List.of("https?://site\\.test/api/notes"))));
        assertThat(
                nonGets(site).stream()
                        .map(FixtureSite.Request::toString)
                        .collect(Collectors.toList()),
                contains("POST site.test/api/notes"));
        Evidence.Observed tags = observedAt(c, "POST http://site.test/api/tags");
        assertThat(tags.riskClass(), is(RiskClass.CHANGE.name()));
        assertThat(tags.body(), is("{\"tag\":\"x\"}"));
        assertThat(
                c.getEvidence().getSkippedActions().stream()
                        .filter(a -> a.url().equals("http://site.test/api/tags"))
                        .map(Evidence.SkippedAction::reason)
                        .collect(Collectors.toList()),
                contains(containsString("not on the change allowlist")));
    }

    @Test
    void anXmlOrYamlBodyIsWrittenFromItsSchemaWhenTheDefinitionGivesNoExample() {
        FixtureSite site =
                api(
                        "{\"openapi\":\"3.0.0\",\"paths\":{"
                                + "\"/api/books\":{\"post\":{\"requestBody\":{\"content\":{\"application/xml\":{"
                                + "\"schema\":{\"$ref\":\"#/components/schemas/Book\"}}}}}},"
                                + "\"/api/shelves\":{\"post\":{\"requestBody\":{\"content\":{\"text/xml; charset=utf-8\":{"
                                + "\"schema\":{\"$ref\":\"#/components/schemas/Shelf\"}}}}}},"
                                + "\"/api/config\":{\"put\":{\"requestBody\":{\"content\":{\"application/yaml\":{"
                                + "\"schema\":{\"type\":\"object\",\"properties\":{\"name\":{\"type\":\"string\"},"
                                + "\"retries\":{\"type\":\"integer\"},\"on\":{\"type\":\"string\",\"example\":\"yes\"}}}}}}}}},"
                                + "\"components\":{\"schemas\":{"
                                + "\"Book\":{\"type\":\"object\",\"xml\":{\"name\":\"book\"},\"properties\":{"
                                + "\"id\":{\"type\":\"integer\",\"xml\":{\"attribute\":true}},"
                                + "\"title\":{\"type\":\"string\",\"example\":\"Tom & <Jerry>\"},"
                                + "\"authors\":{\"type\":\"array\",\"xml\":{\"wrapped\":true},"
                                + "\"items\":{\"type\":\"string\",\"xml\":{\"name\":\"author\"}}},"
                                + "\"note\":{\"type\":\"string\",\"xml\":{\"name\":\"x-note\"}}}},"
                                + "\"Shelf\":{\"type\":\"object\",\"properties\":{"
                                + "\"1st label\":{\"type\":\"string\"},"
                                + "\"tags\":{\"type\":\"array\",\"items\":{\"type\":\"string\"}}}}}}}");
        Crawler c = crawl(site, HOST + "/", readOnly());
        Evidence.Observed book = observedAt(c, "POST http://site.test/api/books");
        assertThat(book.contentType(), is("application/xml"));
        // The element names OpenAPI's XML object gives: the schema's xml.name, an attribute,
        // a wrapped array of named items, a renamed property; text is escaped.
        assertThat(
                book.body(),
                is(
                        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><book id=\"1\"><authors><author>test"
                                + "</author></authors><x-note>test</x-note>"
                                + "<title>Tom &amp; &lt;Jerry&gt;</title></book>"));
        // Without them, the schema's component name is the root, an array repeats its
        // property's element, and a name XML does not allow is made one it does.
        Evidence.Observed shelf = observedAt(c, "POST http://site.test/api/shelves");
        assertThat(shelf.contentType(), is("text/xml; charset=utf-8"));
        assertThat(
                shelf.body(),
                is(
                        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Shelf><_st_label>test</_st_label>"
                                + "<tags>test</tags></Shelf>"));
        // YAML as JSON, which YAML 1.2 reads: "yes" stays a string.
        Evidence.Observed config = observedAt(c, "PUT http://site.test/api/config");
        assertThat(config.contentType(), is("application/yaml"));
        assertThat(config.body(), is("{\"name\":\"test\",\"on\":\"yes\",\"retries\":1}"));
    }

    @Test
    void aSwagger2ApiThatTakesOnlyXmlIsSentXml() {
        FixtureSite site =
                api(
                        "{\"swagger\":\"2.0\",\"consumes\":[\"application/xml\"],\"paths\":{"
                                + "\"/api/orders\":{\"post\":{\"parameters\":[{\"in\":\"body\",\"name\":\"order\","
                                + "\"schema\":{\"$ref\":\"#/definitions/Order\"}}]}},"
                                + "\"/api/blobs\":{\"post\":{\"consumes\":[\"application/octet-stream\"],"
                                + "\"parameters\":[{\"in\":\"body\",\"name\":\"blob\",\"schema\":{\"type\":\"string\"}}]}}},"
                                + "\"definitions\":{\"Order\":{\"type\":\"object\",\"properties\":{"
                                + "\"qty\":{\"type\":\"integer\"},\"sku\":{\"type\":\"string\",\"example\":\"A-1\"}}}}}");
        Crawler c = crawl(site, HOST + "/", config());
        FixtureSite.Request order = requestTo(nonGets(site), "POST site.test/api/orders");
        assertThat(order.headers.get("content-type"), is("application/xml"));
        assertThat(
                order.body,
                is(
                        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Order><qty>1</qty><sku>A-1</sku>"
                                + "</Order>"));
        // A body of a type it cannot write is still only listed.
        assertThat(nonGets(site).size(), is(1));
        assertThat(
                nodes(c, "guest").stream()
                        .filter(n -> !n.verified())
                        .map(n -> n.method() + " " + n.url())
                        .collect(Collectors.toList()),
                hasItem("POST http://site.test/api/blobs"));
    }

    private static FixtureSite.Request requestTo(
            List<FixtureSite.Request> requests, String methodAndUrl) {
        return requests.stream()
                .filter(r -> r.toString().equals(methodAndUrl))
                .findFirst()
                .orElseThrow(() -> new AssertionError("not sent: " + methodAndUrl));
    }
}
