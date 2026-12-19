const fs = require("node:fs");
const path = require("node:path");
const {
  IOSConfig,
  withEntitlementsPlist,
  withInfoPlist,
  withXcodeProject,
} = require("expo/config-plugins");
const { addPbxGroupWithOwnFiles } = require("./pbx-group");

const TARGET = "RakazoTunnel";
const SOURCES = path.join(__dirname, "..", "ios-tunnel");
const BRIDGE = "WireGuardGoBridgeiOS";
const PACKAGE = "wireguard-apple";
/** Pinned to a reviewed commit: the Go bridge `make` builds comes from this checkout. */
const WIREGUARD_REVISION = "2fec12a6e1f6e3460b6ee483aa00ad29cddadab1";
const CONFIGURATIONS = ["Debug", "Release"];

/**
 * Lets the app keep a tunnel to the network a self-hosted server sits in: WireGuard through a
 * packet tunnel extension built on WireGuardKit, and IKEv2 IPsec through the system client.
 * Builds that use it need the Network Extensions capability on their App ID and Go on the
 * build machine (`brew install go`), and run on devices only: WireGuardKit's bridge does not
 * build for the simulator.
 */
function withIosTunnel(config) {
  config = withInfoPlist(config, (config) => {
    // The tunnel module offers the tunnel only when the build names its extension.
    config.modResults.RakazoTunnelProvider = `${config.ios.bundleIdentifier}.tunnel`;
    return config;
  });
  config = withEntitlementsPlist(config, (config) => {
    const entitlements = config.modResults;
    const key = "com.apple.developer.networking.networkextension";
    entitlements[key] = [...new Set([...(entitlements[key] ?? []), "packet-tunnel-provider"])];
    entitlements["com.apple.developer.networking.vpn.api"] = ["allow-vpn"];
    return config;
  });
  return withXcodeProject(config, (config) => {
    addTunnelTarget(config.modResults, config.modRequest.platformProjectRoot, config);
    return config;
  });
}

function addTunnelTarget(project, root, config) {
  const bundleId = config.ios.bundleIdentifier;
  fs.cpSync(SOURCES, path.join(root, TARGET), { recursive: true });
  let uuid = findTarget(project, TARGET);
  if (!uuid) {
    const objects = project.hash.project.objects;
    objects.PBXTargetDependency ??= {};
    objects.PBXContainerItemProxy ??= {};
    uuid = project.addTarget(TARGET, "app_extension", TARGET, `${bundleId}.tunnel`).uuid;
    const group = addPbxGroupWithOwnFiles(project, ["Info.plist"], TARGET, TARGET);
    project.addToPbxGroup(group.uuid, project.getFirstProject().firstProject.mainGroup);
    project.addBuildPhase([], "PBXSourcesBuildPhase", "Sources", uuid);
    project.addBuildPhase([], "PBXFrameworksBuildPhase", "Frameworks", uuid);
    addWireGuardKit(project, uuid);
    addDependency(project, uuid, addGoBridge(project), BRIDGE);
  }
  IOSConfig.XcodeUtils.addBuildSourceFileToGroup({
    filepath: "PacketTunnelProvider.swift",
    groupName: TARGET,
    project,
    targetUuid: uuid,
  });
  // Every run, so the extension's version keeps matching the app's.
  for (const build of buildSettings(project, project.pbxNativeTargetSection()[uuid])) {
    Object.assign(build, {
      APPLICATION_EXTENSION_API_ONLY: "YES",
      CODE_SIGN_ENTITLEMENTS: `${TARGET}/${TARGET}.entitlements`,
      CODE_SIGN_STYLE: "Automatic",
      CURRENT_PROJECT_VERSION: config.ios.buildNumber ?? "1",
      GENERATE_INFOPLIST_FILE: "NO",
      INFOPLIST_FILE: `${TARGET}/Info.plist`,
      IPHONEOS_DEPLOYMENT_TARGET: "16.4",
      MARKETING_VERSION: config.version ?? "1.0",
      PRODUCT_BUNDLE_IDENTIFIER: `"${bundleId}.tunnel"`,
      RAKAZO_APP_ID: bundleId,
      SWIFT_VERSION: "5.0",
      TARGETED_DEVICE_FAMILY: '"1,2"',
    });
  }
}

/** WireGuardKit as a Swift package product linked into the extension. */
function addWireGuardKit(project, targetUuid) {
  const objects = project.hash.project.objects;
  objects.XCRemoteSwiftPackageReference ??= {};
  objects.XCSwiftPackageProductDependency ??= {};
  const packageComment = `XCRemoteSwiftPackageReference "${PACKAGE}"`;
  const reference = add(project, "XCRemoteSwiftPackageReference", packageComment, {
    repositoryURL: `"https://github.com/WireGuard/${PACKAGE}"`,
    requirement: { kind: "revision", revision: WIREGUARD_REVISION },
  });
  const firstProject = project.getFirstProject().firstProject;
  firstProject.packageReferences ??= [];
  firstProject.packageReferences.push({ value: reference, comment: packageComment });

  const product = add(project, "XCSwiftPackageProductDependency", "WireGuardKit", {
    package: reference,
    package_comment: packageComment,
    productName: "WireGuardKit",
  });
  const target = project.pbxNativeTargetSection()[targetUuid];
  target.packageProductDependencies ??= [];
  target.packageProductDependencies.push({ value: product, comment: "WireGuardKit" });
  const buildFile = add(project, "PBXBuildFile", "WireGuardKit in Frameworks", {
    productRef: product,
    productRef_comment: "WireGuardKit",
  });
  const frameworks = target.buildPhases
    .map(({ value }) => objects.PBXFrameworksBuildPhase[value])
    .find(Boolean);
  frameworks.files.push({ value: buildFile, comment: "WireGuardKit in Frameworks" });
}

/**
 * WireGuardKit links `libwg-go.a`, which its package cannot build: this target runs the
 * package's Makefile with Xcode's settings, as WireGuardKit's README describes.
 */
function addGoBridge(project) {
  const objects = project.hash.project.objects;
  objects.PBXLegacyTarget ??= {};
  const settings = {
    IPHONEOS_DEPLOYMENT_TARGET: "16.4",
    PRODUCT_NAME: BRIDGE,
    SDKROOT: "iphoneos",
    SUPPORTED_PLATFORMS: "iphoneos",
  };
  const list = project.addXCConfigurationList(
    CONFIGURATIONS.map((name) => ({
      isa: "XCBuildConfiguration",
      buildSettings: { ...settings },
      name,
    })),
    "Release",
    `Build configuration list for PBXLegacyTarget "${BRIDGE}"`,
  );
  const uuid = add(project, "PBXLegacyTarget", BRIDGE, {
    buildArgumentsString: '"$(ACTION)"',
    buildConfigurationList: list.uuid,
    buildConfigurationList_comment: `Build configuration list for PBXLegacyTarget "${BRIDGE}"`,
    buildPhases: [],
    buildToolPath: "/usr/bin/make",
    buildWorkingDirectory: `"\${BUILD_DIR%Build/*}SourcePackages/checkouts/${PACKAGE}/Sources/WireGuardKitGo"`,
    dependencies: [],
    name: BRIDGE,
    passBuildSettingsInEnvironment: 1,
    productName: BRIDGE,
  });
  project.getFirstProject().firstProject.targets.push({ value: uuid, comment: BRIDGE });
  return uuid;
}

/** The xcode library's `addTargetDependency` only knows native targets. */
function addDependency(project, targetUuid, dependencyUuid, name) {
  const { rootObject, rootObject_comment } = project.hash.project;
  const proxy = add(project, "PBXContainerItemProxy", "PBXContainerItemProxy", {
    containerPortal: rootObject,
    containerPortal_comment: rootObject_comment,
    proxyType: 1,
    remoteGlobalIDString: dependencyUuid,
    remoteInfo: name,
  });
  const dependency = add(project, "PBXTargetDependency", "PBXTargetDependency", {
    target: dependencyUuid,
    target_comment: name,
    targetProxy: proxy,
    targetProxy_comment: "PBXContainerItemProxy",
  });
  project.pbxNativeTargetSection()[targetUuid].dependencies.push({
    value: dependency,
    comment: "PBXTargetDependency",
  });
}

function add(project, isa, comment, fields) {
  const uuid = project.generateUuid();
  const section = project.hash.project.objects[isa];
  section[uuid] = { isa, ...fields };
  section[`${uuid}_comment`] = comment;
  return uuid;
}

function findTarget(project, name) {
  const targets = project.pbxNativeTargetSection();
  return Object.keys(targets).find((id) => targets[id]?.name?.replaceAll?.('"', "") === name);
}

function buildSettings(project, target) {
  const list = project.hash.project.objects.XCConfigurationList[target.buildConfigurationList];
  const settings = project.pbxXCBuildConfigurationSection();
  return list.buildConfigurations.map(({ value }) => settings[value].buildSettings);
}

module.exports = withIosTunnel;
module.exports.addTunnelTarget = addTunnelTarget;
