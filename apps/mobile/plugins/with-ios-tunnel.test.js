import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { expect, it } from "vitest";
import config from "../app.json";
import { addTunnelTarget } from "./with-ios-tunnel.js";

const require = createRequire(import.meta.url);
const plugins = require.resolve("expo/config-plugins");
const expoRoot = dirname(require.resolve("expo/package.json"));
const xcode = createRequire(require.resolve("@expo/config-plugins", { paths: [dirname(plugins)] }))(
  "xcode",
);

const values = (section) =>
  Object.entries(section ?? {})
    .filter(([key]) => !key.endsWith("_comment"))
    .map(([, value]) => value);

it("adds the tunnel extension, WireGuardKit and its Go bridge once across prebuilds", () => {
  const directory = mkdtempSync(join(tmpdir(), "rakazo-tunnel-target-"));
  try {
    const file = join(directory, "project.pbxproj");
    writeFileSync(
      file,
      execFileSync("tar", [
        "-xOf",
        join(expoRoot, "template.tgz"),
        "package/ios/HelloWorld.xcodeproj/project.pbxproj",
      ]),
    );
    for (let run = 0; run < 2; run++) {
      const project = xcode.project(file);
      project.parseSync();
      addTunnelTarget(project, directory, config.expo);
      writeFileSync(file, project.writeSync());
    }
    const text = readFileSync(file, "utf8");
    const project = xcode.project(file);
    project.parseSync();
    const objects = project.hash.project.objects;

    const [extension, ...extraExtensions] = values(objects.PBXNativeTarget).filter(
      (target) => target.name.replaceAll('"', "") === "RakazoTunnel",
    );
    expect(extraExtensions).toHaveLength(0);
    expect(extension.productType).toBe('"com.apple.product-type.app-extension"');

    const [bridge, ...extraBridges] = values(objects.PBXLegacyTarget);
    expect(extraBridges).toHaveLength(0);
    expect(text).toContain(
      `buildWorkingDirectory = "\${BUILD_DIR%Build/*}SourcePackages/checkouts/wireguard-apple/Sources/WireGuardKitGo";`,
    );
    const dependsOnBridge = extension.dependencies.some(
      ({ value }) =>
        objects.PBXTargetDependency[value].target === Object.keys(objects.PBXLegacyTarget)[0],
    );
    expect(bridge.name).toBe("WireGuardGoBridgeiOS");
    expect(dependsOnBridge).toBe(true);

    const [wireguard, ...extraPackages] = values(objects.XCRemoteSwiftPackageReference);
    expect(extraPackages).toHaveLength(0);
    expect(wireguard.requirement).toEqual({
      kind: "revision",
      revision: "2fec12a6e1f6e3460b6ee483aa00ad29cddadab1",
    });
    const linked = extension.buildPhases
      .map(({ value }) => objects.PBXFrameworksBuildPhase[value])
      .find(Boolean)
      .files.map(({ value }) => objects.PBXBuildFile[value].productRef);
    expect(linked).toEqual([extension.packageProductDependencies[0].value]);

    const settings = objects.XCConfigurationList[
      extension.buildConfigurationList
    ].buildConfigurations.map(({ value }) => objects.XCBuildConfiguration[value].buildSettings);
    for (const build of settings) {
      expect(build.PRODUCT_BUNDLE_IDENTIFIER).toBe('"com.rakazo.app.tunnel"');
      expect(build.CODE_SIGN_ENTITLEMENTS).toBe("RakazoTunnel/RakazoTunnel.entitlements");
    }
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
