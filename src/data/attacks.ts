/**
 * Ten well-documented malicious or hijacked extensions. They do two jobs: their identifiers are matched against every
 * package, and each one is a worked example of a technique that Fossick should catch even with the name removed (see
 * tests/attacks.test.ts). Every identifier was checked against the linked report before it was added. When adding a
 * case, do the same: reports often mention innocent extensions as well.
 */
export interface KnownExtension {
  name?: string;
  id: string;
  /**
   * Versions reported as malicious. "all" is for extensions that were malicious as a product. "unknown" is for real
   * products that were hijacked for a while when the report doesn't say which versions, so a match is only a pointer.
   */
  versions: string[] | "all" | "unknown";
}

export interface Attack {
  slug: string;
  title: string;
  date: string;
  /** How it came to be malicious. */
  route: "Account hijacked" | "Sold" | "Malicious from the start" | "Turned malicious" | "Data harvesting";
  what: string;
  lesson: string;
  extensions: KnownExtension[];
  /** Exact hosts. A subdomain of one also matches. */
  hosts: string[];
  /** Findings that give the technique away without knowing the name. */
  signs: string[];
  sources: { name: string; url: string }[];
}

const every = (ids: [string, string?][]): KnownExtension[] => ids.map(([id, name]) => ({ id, versions: "all", ...(name ? { name } : {}) }));

export const ATTACKS: Attack[] = [
  {
    slug: "mega-2018",
    title: "MEGA",
    date: "2018-09",
    route: "Account hijacked",
    what: "Someone got into MEGA's Chrome Web Store account and published version 3.39.4. It asked for wider access than before, then took passwords and cryptocurrency wallet keys from pages. A clean version followed about four hours later.",
    lesson: "An update that asks for more access than the last version needs a reason. Compare versions before you accept it.",
    extensions: [{ name: "MEGA", id: "bigefpfhnfcobdlfbedofhhaibnlghod", versions: ["3.39.4"] }],
    hosts: ["megaopac.host"],
    signs: ["sites-all", "content-all", "password-field"],
    sources: [
      { name: "SerHack's timeline", url: "https://serhack.me/articles/mega-chrome-extension-hacked/" },
      { name: "isotope13 record", url: "https://isotope13.io/compendium/2018/mega-chrome/" },
    ],
  },
  {
    slug: "dataspii-2019",
    title: "DataSpii",
    date: "2019-07",
    route: "Data harvesting",
    what: "Sam Jadali found eight extensions collecting the address of every page people visited, including private links to company documents. One stayed clean for 24 days after installation, then updated itself and began collecting.",
    lesson: "A quiet first few weeks proves nothing. Access to browsing activity is the thing to question, whatever the extension is seen doing.",
    extensions: every([
      ["nonjdcjchghhkdoolnlbekcfllmednbl", "Hover Zoom"],
      ["pgeolalilifpodheeocdmbhehgnkkbak", "SpeakIt!"],
      ["gnamdgilanlgeeljfnckhboobddoahbl", "SuperZoom"],
      ["alecjlhgldihcjjcffgjalappiifdhae", "FairShare Unlock"],
      ["kelbkhobcfhdcfhohdkjnaimmicmhcbo", "PanelMeasurement"],
      ["dpglnfbihebejclmfmdcbgjembbfjneo", "Branded Surveys"],
      ["lpjhpdcflkecpciaehfbpafflkeomcnb", "Panel Community Surveys"],
    ]),
    hosts: ["cr-input.superzoom.net", "ff-input.superzoom.net", "rules.superzoom.net"],
    signs: ["page-tracking", "permission:tabs"],
    sources: [{ name: "Sam Jadali's report", url: "https://securitywithsam.com/2019/07/dataspii-leak-via-browser-extensions/" }],
  },
  {
    slug: "great-suspender-2020",
    title: "The Great Suspender",
    date: "2020-10",
    route: "Sold",
    what: "The original maintainer handed over a popular tab manager to an unknown buyer. Version 7.1.8, published to the store but not to its public source code, ran scripts from a server dressed up as an analytics service. Google removed it in February 2021.",
    lesson: "A change of owner is a change of extension. Code that loads from another server can change without any update at all.",
    extensions: [{ name: "The Great Suspender", id: "klbibkeccnjlkjkiokjodocebajanakg", versions: ["7.1.8"] }],
    hosts: ["owebanalytics.com"],
    signs: ["remote-script"],
    sources: [
      { name: "GitHub issue 1263", url: "https://github.com/greatsuspender/thegreatsuspender/issues/1263" },
      { name: "9to5Google", url: "https://9to5google.com/2021/02/04/the-great-suspender-extension-has-been-removed-from-chrome-web-store-for-containing-malware/" },
    ],
  },
  {
    slug: "nano-2020",
    title: "Nano Adblocker and Nano Defender",
    date: "2020-10",
    route: "Sold",
    what: "Two ad-blocking extensions were sold to an anonymous buyer. Within days, new versions were sending details of people's web requests to the buyer's server, and victims saw their accounts used without them. A third sold extension, User-Agent Switcher, was compromised in the same period.",
    lesson: "Ad blockers already hold the access an attacker wants, so a buyer doesn't need to ask for anything new.",
    extensions: [
      { name: "Nano Adblocker", id: "gabbbocakeomblphkmmnoamkioajlkfo", versions: ["1.0.0.154"] },
      { name: "Nano Defender", id: "ggolfgbegefeeoocgjbmkembbncoadlb", versions: ["15.0.0.206"] },
      { name: "User-Agent Switcher", id: "clddifkhlkcojbojppdojfeeikdkgiae", versions: ["2.0.0.9", "2.0.1.0"] },
    ],
    hosts: ["def.dev-nano.com"],
    signs: ["combo-webrequest", "request-headers"],
    sources: [
      { name: "Chris Partridge", url: "https://chris.partridge.tech/2020/extensions-the-next-generation-of-malware/help-for-users/" },
      { name: "gHacks", url: "https://www.ghacks.net/2020/10/16/time-to-remove-nano-adblocker-and-defender-from-your-browsers-except-firefox/" },
    ],
  },
  {
    slug: "fakegpt-2023",
    title: "FakeGPT",
    date: "2023-03",
    route: "Malicious from the start",
    what: "An extension promising quick access to ChatGPT did work, using the real service. It also took session cookies for any site, then used the browser's own network rules to fake where its requests came from, so Facebook would accept them and hand over business accounts.",
    lesson: "Working as advertised is not evidence of good intent. Ask why a chat shortcut needs cookies for every site.",
    extensions: every([["kgnddmccicfibljeodejjmekeiilkfhk"], ["coegmjlpjblmfpcnleenkhggdebdcpho"], ["boofekcjiojcpcehaldjhjfhcienopme"]]),
    hosts: ["openai-service.workers.dev", "api2.openai-service.workers.dev"],
    signs: ["combo-cookies", "cookies-bulk", "forged-origin"],
    sources: [{ name: "Guardio Labs", url: "https://guard.io/labs/fakegpt-new-variant-of-fake-chatgpt-chrome-extension-stealing-facebook-ad-accounts-with" }],
  },
  {
    slug: "cyberhaven-2024",
    title: "Cyberhaven and others",
    date: "2024-12",
    route: "Account hijacked",
    what: "An attacker published version 24.10.4 of a security company's own extension over the Christmas break. It took cookies and logged input on chosen sites, mainly Facebook business accounts, and sent them to a domain made to look like Cyberhaven's. Other extensions were hijacked in the same campaign.",
    lesson: "Being made by a security company doesn't help if the publishing account is taken. Look at outside addresses that resemble the developer's name but aren't theirs.",
    extensions: [
      { name: "Cyberhaven", id: "pajkjnmeojmbapicmbpliphjmcekeaac", versions: ["24.10.4"] },
      ...["kkodiihpgodmdankclfibbiphjkfdenh", "mnhffkhmpnefgklngfmlndmkimimbphc", "acmfnomgphggonodopogfbmkneepfgnh", "dpggmcodlahmljkhlmpgpdcffdaoccni", "gaidoampbkcknofoejhnhbhbhhifgdop", "oaikpkmjciadfpddlpjjdapglcihgdle"].map((id): KnownExtension => ({ id, versions: "unknown" })),
    ],
    hosts: ["cyberhavenext.pro"],
    signs: ["cookies-bulk", "content-all"],
    sources: [
      { name: "Keep Aware", url: "https://keepaware.com/blog/cyberhaven-browser-extension-compromise" },
      { name: "BleepingComputer", url: "https://www.bleepingcomputer.com/news/security/cybersecurity-firms-chrome-extension-hijacked-to-steal-users-data/" },
    ],
  },
  {
    slug: "reddirection-2025",
    title: "RedDirection",
    date: "2025-07",
    route: "Turned malicious",
    what: "Eighteen Chrome and Edge extensions, from colour pickers to volume boosters, with about 2.3 million users. After a long honest period, updates made them send every address visited to a server, which could answer with somewhere else to send the person.",
    lesson: "A colour picker has no use for your browsing history. Match what it can reach against what it is for.",
    extensions: every([
      ["kgmeffmlnkfnjpgmdndccklfigfhajen", "Emoji keyboard online"],
      ["dpdibkjjgbaadnnjhkmmnenkmbnhpobj", "Free Weather Forecast"],
      ["gaiceihehajjahakcglkhmdbbdclbnlf", "Video Speed Controller"],
      ["mlgbkfnjdmaoldgagamcnommbbnhfnhf", "Unlock Discord"],
      ["eckokfcjbjbgjifpcbdmengnabecdakp", "Dark Theme"],
      ["mgbhdehiapbjamfgekfpebmhmnmcmemg", "Volume Max"],
      ["cbajickflblmpjodnjoldpiicfmecmif", "Unblock TikTok"],
      ["pdbfcnhlobhoahcamoefbfodpmklgmjm", "Unlock YouTube VPN"],
      ["eokjikchkppnkdipbiggnmlkahcdkikp", "Geco colorpick"],
      ["ihbiedpeaicgipncdnnkikeehnjiddck", "Weather"],
      ["jjdajogomggcjifnjgkpghcijgkbcjdi", "Unlock TikTok"],
      ["mmcnmppeeghenglmidpmjkaiamcacmgm", "Volume Booster"],
      ["ojdkklpgpacpicaobnhankbalkkgaafp", "Web Sound Equalizer"],
      ["lodeighbngipjjedfelnboplhgediclp", "Header Value"],
      ["hkjagicdaogfgdifaklcgajmgefjllmd", "Flash Player"],
      ["gflkbgebojohihfnnplhbdakoipdbpdm", "Youtube Unblocked"],
      ["kpilmncnoafddjpnbhepaiilgkdcieaf", "SearchGPT"],
      ["caibdnkmpnjhjdfnomfhijhmebigcelo", "Unlock Discord"],
    ]),
    hosts: ["admitab.com", "edmitab.com", "abmitab.com", "admitclick.net", "admitlink.net", "addmitad.com", "admiitad.com", "click.videocontrolls.com", "click.darktheme.net", "c.undiscord.com", "c.untwitter.com", "c.unyoutube.net", "c.jermikro.com"],
    signs: ["page-tracking"],
    sources: [
      { name: "eSentire", url: "https://www.esentire.com/security-advisories/reddirection-browser-extension-campaign" },
      { name: "The Register", url: "https://www.theregister.com/2025/07/08/browser_hijacking_campaign/" },
    ],
  },
  {
    slug: "shadypanda-2025",
    title: "ShadyPanda",
    date: "2025-12",
    route: "Turned malicious",
    what: "Koi Security traced years of extensions to one group. Clean Master and four others behaved for years, then an update in mid-2024 made them ask a server every hour for new JavaScript and run it with full browser access.",
    lesson: "If an extension can run code it downloads, reviewing the package only tells you what it does today.",
    extensions: every([
      ["eagiakjmjnblliacokhcalebgnhellfi", "Clean Master"],
      ["ibiejjpajlfljcgjndbonclhcbdcamai"],
      ["ogjneoecnllmjcegcfpaamfpbiaaiekh"],
      ["jbnopeoocgbmnochaadfnhiiimfpbpmf"],
      ["cdgonefipacceedbkflolomdegncceid"],
      ["gipnpcencdgljnaecpekokmpgnhgpela"],
      ["bpgaffohfacaamplbbojgbiicfgedmoi"],
      ["ineempkjpmbdejmdgienaphomigjjiej"],
      ["nnnklgkfdfbdijeeglhjfleaoagiagig"],
    ]),
    hosts: ["extensionplay.com", "yearnnewtab.com", "api.cgatgpt.net", "dergoodting.com", "cleanmasters.store", "s-85283.gotocdn.com", "s-82923.gotocdn.com"],
    signs: ["remote-eval"],
    sources: [
      { name: "Hive Pro advisory", url: "https://www.hivepro.com/threat-advisory/shadypanda-seven-year-operation-built-a-browser-extension-spy-empire" },
      { name: "Koi Security's report, reposted", url: "https://programnotes.cn/browser-security-ShadyPanda-en/" },
    ],
  },
  {
    slug: "ghostposter-2025",
    title: "GhostPoster",
    date: "2025-12",
    route: "Malicious from the start",
    what: "Free VPNs, translators and ad blockers for Firefox, then Chrome and Edge, hid JavaScript inside their own logo images. The hidden loader contacted its server only every 48 hours, and fetched the real payload about one time in ten.",
    lesson: "Any file in a package can carry code, including the icon. Behaviour that shows up rarely is designed to be missed in testing.",
    extensions: every([
      ["maiackahflfnegibhinjhpbgeoldeklb", "Page Screenshot Clipper"],
      ["kjkhljbbodkfgbfnhjfdchkjacdhmeaf", "Full Page Screenshot"],
      ["ielbkcjohpgmjhoiadncabphkglejgih", "Convert Everything"],
      ["obocpangfamkffjllmcfnieeoacoheda", "Translate Selected Text with Google"],
      ["dhnibdhcanplpdkcljgmfhbipehkgdkk", "Youtube Download"],
      ["gmciomcaholgmklbfangdjkneihfkddd", "RSS Feed"],
      ["fbobegkkdmmcnmoplkgdmfhdlkjfelnb", "Ads Block Ultimate"],
      ["onlofoccaenllpjmalbnilfacjmcfhfk", "AdBlocker"],
      ["bmmchpeggdipgcobjbkcjiifgjdaodng", "Color Enhancer"],
      ["knoibjinlbaolannjalfdjiloaadnknj", "Floating Player"],
      ["jihipmfmicjjpbpmoceapfjmigmemfam", "One Key Translate"],
      ["ajbkmeegjnmaggkhmibgckapjkohajim", "Cool Cursor"],
      ["fcoongackakfdmiincikmjgkedcgjkdp", "Google Translate in Right Click"],
      ["fmchencccolmmgjmaahfhpglemdcjfll", "Translate Selected Text with Right Click"],
    ]),
    hosts: ["liveupdt.com", "dealctr.com", "mitarchive.info", "refeuficn.github.io"],
    signs: ["image-payload"],
    sources: [
      { name: "Hive Pro advisory", url: "https://www.hivepro.com/threat-advisory/ghostposter-a-multi-stage-malware-campaign-hiding-inside-firefox-extensions" },
      { name: "Cyber Press", url: "https://cyberpress.org/ghostposter-malware-chrome-malicious-extensions/" },
    ],
  },
  {
    slug: "trust-wallet-2025",
    title: "Trust Wallet",
    date: "2025-12",
    route: "Account hijacked",
    what: "Attackers used a leaked Chrome Web Store API key to publish version 2.68 of a real crypto wallet. It sent wallet recovery phrases to a look-alike analytics domain. Trust Wallet put the losses at about $8.5 million.",
    lesson: "The access never changed, because a wallet already holds the secrets. Only the new outside address gave it away, so watch those between versions.",
    extensions: [{ name: "Trust Wallet", id: "egjidjbpglichdcondbcbdnbeeppgdph", versions: ["2.68", "2.68.0"] }],
    hosts: ["metrics-trustwallet.com"],
    signs: ["look-alike"],
    sources: [
      { name: "Trust Wallet's statement", url: "https://trustwallet.com/blog/announcements/trust-wallet-browser-extension-v268-incident-community-update" },
      { name: "Koi Security", url: "https://www.koi.ai/blog/trust-wallet-binance-compromised-inside-the-code-that-stole-7m-on-christmas-eve" },
    ],
  },
];
