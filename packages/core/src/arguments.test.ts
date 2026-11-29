import { describe, expect, it } from "vitest";
import { argumentRolesSummary, extractArgumentFields } from "./arguments.js";

describe("argument role extraction", () => {
  it("keeps field roles for bare www values and link-like keys", () => {
    expect(extractArgumentFields({
      file_path: "www.example.test/docs",
      link_path: "notes.txt",
      link: "www.example.test",
      target: "www.example.test/invoice",
      query: "www.example.test/query",
      params: { website: "www.example.test" },
      command: "www.example.test",
      headers: { link: "www.example.test" }
    }).map(({ role }) => role)).toEqual([
      "file_path", "file_path", "unknown", "unknown", "http_query", "http_query", "shell_command", "http_header"
    ]);
  });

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
});
