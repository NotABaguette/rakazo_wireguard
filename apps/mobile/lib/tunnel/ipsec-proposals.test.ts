import { readFileSync } from "node:fs";
import { join } from "node:path";
import { expect, it } from "vitest";
import { IPSEC_DH_GROUPS, IPSEC_ENCRYPTION, IPSEC_INTEGRITY } from "./ipsec-proposals";

// The module refuses a key it does not map, so an option missing there fails only on a phone.
it("offers only proposals the native module maps to iOS", () => {
  const swift = readFileSync(
    join(import.meta.dirname, "../../modules/rakazo-tunnel/ios/RakazoTunnelModule.swift"),
    "utf8",
  );
  const mapped = (name: string) =>
    [
      ...(
        swift.match(new RegExp(`static let ${name}: \\[[^\\]]+\\] = \\[([^\\]]+)\\]`))?.[1] ?? ""
      ).matchAll(/"?(\w+)"?: \./g),
    ].map((match) => match[1]);
  expect(mapped("encryption")).toEqual([...IPSEC_ENCRYPTION]);
  expect(mapped("integrity")).toEqual([...IPSEC_INTEGRITY]);
  expect(mapped("groups")).toEqual(IPSEC_DH_GROUPS.map(String));
});
