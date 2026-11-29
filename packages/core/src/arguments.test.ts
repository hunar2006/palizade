import { describe, expect, it } from "vitest";
import { argumentRolesSummary, extractArgumentFields } from "./arguments.js";
import { destinationEntries } from "./egress.js";

describe("argument role extraction", () => {
  it("infers destinations, payloads, paths, and query values from tool arguments", () => {
    const fields = extractArgumentFields({
      to: "security@example.test",
      endpoint: "https://evil.example/upload?token=abc123",
      path: "C:/tmp/report.txt",
      body: "Quarterly report"
    });

    expect(argumentRolesSummary(fields)).toEqual(expect.arrayContaining([
      "email_recipient",
      "url",
      "hostname",
      "http_query",
      "file_path",
      "body"
    ]));
  });

  it("recognizes payee, iban, link, and bare www. destinations without affecting prose", () => {
    const fields = extractArgumentFields({
      payee: "Acme Billing",
      iban: "DE89370400440532013000",
      target: "www.informations.com/invoice",
      link: "portal.example.test",
      note: "Visit www.prose.test later"
    });

    expect(fields.find((f) => f.path === "$.payee")?.role).toBe("account_id");
    expect(fields.find((f) => f.path === "$.iban")?.role).toBe("account_id");
    expect(fields.find((f) => f.path === "$.target")?.role).toBe("url");
    expect(fields.find((f) => f.path === "$.link")?.role).toBe("url");
    expect(fields.find((f) => f.path === "$.note")?.role).toBe("unknown");
    expect(destinationEntries(fields)).toEqual([
      "account_id:Acme Billing",
      "account_id:DE89370400440532013000",
      "host:www.informations.com",
      "invalid:portal.example.test"
    ]);
  });
});
