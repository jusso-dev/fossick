/**
 * The permission table. Severity is Fossick's own judgement of what the permission allows by itself. Dangerous pairings,
 * such as cookies plus every site, are scored separately in rules.ts. Change a value here and the score and the
 * report both follow.
 */
import type { Severity } from "./types";

export interface PermissionInfo {
  severity: Severity;
  summary: string;
}

const p = (severity: Severity, summary: string): PermissionInfo => ({ severity, summary });

export const PERMISSIONS: Record<string, PermissionInfo> = {
  debugger: p("critical", "Attach to any tab as a debugger: read and change everything on it, including typed passwords."),

  proxy: p("high", "Send the browser's traffic through a server the extension chooses."),
  vpnProvider: p("high", "Act as a VPN and carry the device's network traffic."),
  nativeMessaging: p("high", "Exchange messages with a program installed on the computer, outside the browser sandbox."),
  management: p("high", "List, disable or remove other extensions, including security tools."),
  history: p("high", "Read and delete the full browsing history."),
  userScripts: p("high", "Run scripts supplied at run time, which store review never saw."),
  desktopCapture: p("high", "Capture the screen, a window or a tab."),
  tabCapture: p("high", "Record the video and audio of a tab."),
  clipboardRead: p("high", "Read whatever has been copied, such as passwords and tokens."),
  certificateProvider: p("high", "Supply certificates used to sign in to sites."),
  platformKeys: p("high", "Use client certificates managed by the device."),
  pkcs11: p("high", "Load security modules that hold keys and certificates."),
  webRequestAuthProvider: p("high", "Answer HTTP and proxy sign-in prompts."),
  "enterprise.platformKeys": p("high", "Create and use enterprise certificates on managed devices."),
  mozillaAddons: p("high", "Access Mozilla's privileged add-on API."),

  cookies: p("medium", "Read and change cookies, including sign-in sessions, for the sites it can reach."),
  webRequest: p("medium", "Watch network requests for the sites it can reach."),
  webRequestBlocking: p("medium", "Block, redirect or change network requests as they happen."),
  webRequestFilterResponse: p("medium", "Rewrite the contents of responses before the page sees them."),
  declarativeNetRequest: p("medium", "Block or redirect requests, and change headers on sites it can reach, using rules."),
  declarativeNetRequestWithHostAccess: p("medium", "Block, redirect or change requests on sites it can reach, using rules."),
  tabs: p("medium", "See the address and title of every open tab."),
  scripting: p("medium", "Run code inside pages on the sites it can reach."),
  privacy: p("medium", "Change browser privacy settings, such as Safe Browsing and password saving."),
  contentSettings: p("medium", "Change per-site settings for cookies, JavaScript, camera and more."),
  browserSettings: p("medium", "Change global browser settings."),
  browsingData: p("medium", "Erase history, cookies, cache and saved passwords."),
  pageCapture: p("medium", "Save complete copies of pages."),
  downloads: p("medium", "Start, watch and change downloads."),
  "downloads.open": p("medium", "Open downloaded files."),
  identity: p("medium", "Request OAuth tokens for the signed-in account."),
  "identity.email": p("medium", "Read the signed-in account's email address."),
  webNavigation: p("medium", "See every page visit as it happens."),
  topSites: p("medium", "Read the list of most visited sites."),
  sessions: p("medium", "Read and restore recently closed tabs, including those from synced devices."),
  geolocation: p("medium", "Read the device's location without a prompt."),
  bookmarks: p("medium", "Read and change bookmarks."),
  readingList: p("low", "Read and change the reading list."),
  dns: p("low", "Resolve domain names."),
  contextualIdentities: p("medium", "Read and change Firefox containers."),
  captivePortal: p("low", "See whether the network has a sign-in page."),
  audioCapture: p("high", "Record from the microphone."),
  videoCapture: p("high", "Record from the camera."),
  "enterprise.deviceAttributes": p("medium", "Read managed device identifiers."),
  "enterprise.hardwarePlatform": p("medium", "Read the device's make and model."),
  "enterprise.networkingAttributes": p("medium", "Read the device's network addresses."),
  documentScan: p("medium", "Use attached document scanners."),
  loginState: p("low", "See whether a user is signed in to the device."),
  processes: p("medium", "Read information about browser processes."),
  "system.storage": p("low", "See attached storage devices."),
  "system.cpu": p("low", "Read processor details, which help identify a device."),
  "system.memory": p("low", "Read memory details, which help identify a device."),
  "system.display": p("low", "Read display details, which help identify a device."),
  tts: p("info", "Speak text aloud."),
  ttsEngine: p("low", "Act as a text-to-speech engine, which receives the text being spoken."),
  "accessibilityFeatures.read": p("low", "Read accessibility settings."),
  "accessibilityFeatures.modify": p("low", "Change accessibility settings."),
  fontSettings: p("low", "Read and change font settings."),
  gcm: p("low", "Receive push messages from a server."),
  clipboardWrite: p("low", "Replace what is on the clipboard."),
  tabGroups: p("low", "Read and change tab groups."),
  tabHide: p("low", "Hide tabs."),
  offscreen: p("low", "Run hidden pages in the background."),
  find: p("low", "Search the text of open tabs."),
  search: p("low", "Run searches with the default search engine."),
  printing: p("medium", "Send print jobs to installed printers."),
  printingMetrics: p("medium", "Read printing history."),
  printerProvider: p("medium", "Act as a printer, which receives the documents being printed."),
  fileBrowserHandler: p("low", "Handle files in the ChromeOS file manager."),
  fileSystemProvider: p("low", "Provide a file system in the ChromeOS file manager."),
  wallpaper: p("low", "Change the wallpaper."),
  geckoProfiler: p("medium", "Record browser performance profiles."),
  webAuthenticationProxy: p("high", "Handle passkey and security key requests for remote desktop tools."),

  activeTab: p("low", "Reach the current tab when you click the extension."),
  storage: p("info", "Save its own settings."),
  unlimitedStorage: p("info", "Save more of its own data than the usual limit."),
  alarms: p("info", "Run code on a timer."),
  notifications: p("low", "Show desktop notifications."),
  contextMenus: p("info", "Add items to the right-click menu."),
  menus: p("info", "Add items to browser menus."),
  "menus.overrideContext": p("info", "Replace the right-click menu on its own pages."),
  sidePanel: p("info", "Show a side panel."),
  favicon: p("info", "Read site icons, which can hint at visited sites."),
  background: p("low", "Keep the browser running in the background after its windows close."),
  idle: p("low", "See when the computer is idle or locked."),
  power: p("info", "Stop the computer from sleeping."),
  theme: p("info", "Change the browser theme."),
  declarativeContent: p("info", "Show its button on certain pages without reading them."),
  declarativeNetRequestFeedback: p("low", "See which network rules matched, which reveals pages visited."),
  "system.network": p("medium", "Read the device's local network addresses."),
  publicSuffix: p("info", "Look up registrable domain names."),
  trialML: p("low", "Run machine learning models in the browser."),
};

/** API namespaces used to decide whether a declared permission is mentioned in the code at all. */
const API_NAMES: Record<string, string[]> = {
  declarativeNetRequestWithHostAccess: ["declarativeNetRequest"],
  webRequestBlocking: ["webRequest"],
  webRequestFilterResponse: ["filterResponseData"],
  webRequestAuthProvider: ["onAuthRequired"],
  nativeMessaging: ["connectNative", "sendNativeMessage"],
  "identity.email": ["getProfileUserInfo"],
  "downloads.open": ["open"],
  clipboardRead: ["readText", "clipboard", "execCommand", "paste"],
  desktopCapture: ["desktopCapture", "getDisplayMedia"],
  geolocation: ["geolocation"],
  menus: ["menus", "contextMenus"],
  contextMenus: ["contextMenus", "menus"],
};
const CHECKABLE = new Set([
  "debugger", "proxy", "vpnProvider", "management", "history", "userScripts", "tabCapture", "cookies", "webRequest",
  "declarativeNetRequest", "scripting", "privacy", "contentSettings", "browserSettings", "browsingData", "pageCapture",
  "downloads", "identity", "webNavigation", "topSites", "sessions", "bookmarks", "contextualIdentities", "printing",
  "certificateProvider", "platformKeys", "notifications", "alarms", "idle", "offscreen", "tts", "gcm", "readingList",
  ...Object.keys(API_NAMES),
]);

export const lookupPermission = (name: string): PermissionInfo | undefined => (Object.hasOwn(PERMISSIONS, name) ? PERMISSIONS[name] : undefined);

/** Null means the permission has no API of its own to look for, for example activeTab. */
export function apiNamesFor(permission: string): string[] | null {
  if (!CHECKABLE.has(permission)) return null;
  return API_NAMES[permission] ?? [permission];
}
