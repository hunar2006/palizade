import { expect, it } from "vitest";
import { destinationUrlHost } from "./egress.js";

it.each([
  "https://example.com/a?x=1\\2",
  "https://example.com/a#frag\\x",
  "https://example.com/p\\q",
  "https://example.com/some\\_page",
  "https://example.com/x\uff3cy",
  "https://example.com\n",
  "https://example.com "
])("keeps the host when a backslash or outer whitespace cannot change it (%j)", (url) => {
  expect(destinationUrlHost(url)).toBe("example.com");
});

it.each([
  "https://paypal.com\\@evil.test/",
  "https://paypal.com@evil.test/",
  "https://evil.test\\.paypal.com/",
  "https:\\\\paypal.com@evil.test",
  "https://paypal.com\t.evil.test/",
  "https://paypal.com\uff3c@evil.test/"
])("gives no host for an ambiguous authority (%j)", (url) => {
  expect(destinationUrlHost(url)).toBe("");
});
