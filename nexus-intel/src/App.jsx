import { useState, useEffect, useRef, useCallback } from "react";
import * as d3 from "d3";

/* ═══════════════════════════════════════════
   THREAT INTELLIGENCE DATABASE
   ═══════════════════════════════════════════ */

const THREAT_DATA = {
  nodes: [
    { id: "apt28", label: "APT28 (Fancy Bear)", type: "actor", severity: "critical", description: "Russian state-sponsored cyber espionage group linked to GRU military intelligence", country: "Russia", first_seen: "2004" },
    { id: "apt29", label: "APT29 (Cozy Bear)", type: "actor", severity: "critical", description: "Russian SVR-linked advanced persistent threat group behind SolarWinds compromise", country: "Russia", first_seen: "2008" },
    { id: "lazarus", label: "Lazarus Group", type: "actor", severity: "critical", description: "North Korean state-sponsored hacking group, financially motivated operations", country: "North Korea", first_seen: "2009" },
    { id: "apt41", label: "APT41 (Wicked Panda)", type: "actor", severity: "high", description: "Chinese state-sponsored dual espionage and cybercrime group", country: "China", first_seen: "2012" },
    { id: "sandworm", label: "Sandworm Team", type: "actor", severity: "critical", description: "Russian GRU Unit 74455, responsible for destructive cyber operations worldwide", country: "Russia", first_seen: "2009" },
    { id: "kimsuky", label: "Kimsuky", type: "actor", severity: "high", description: "North Korean espionage group targeting think tanks and government entities", country: "North Korea", first_seen: "2013" },
    { id: "notpetya", label: "NotPetya", type: "malware", severity: "critical", description: "Destructive wiper disguised as ransomware, caused $10B+ global damage in 2017" },
    { id: "solarwinds", label: "SUNBURST", type: "malware", severity: "critical", description: "Supply chain backdoor implanted in SolarWinds Orion updates, discovered Dec 2020" },
    { id: "wannacry", label: "WannaCry", type: "malware", severity: "high", description: "Self-propagating ransomware exploiting EternalBlue, hit 150+ countries in May 2017" },
    { id: "cobaltstrike", label: "Cobalt Strike", type: "malware", severity: "high", description: "Commercial penetration testing tool widely abused by threat actors for C2" },
    { id: "emotet", label: "Emotet", type: "malware", severity: "high", description: "Modular botnet and malware-as-a-service distribution platform" },
    { id: "blackenergy", label: "BlackEnergy", type: "malware", severity: "critical", description: "ICS-targeting malware used in Ukraine power grid attacks" },
    { id: "industroyer", label: "Industroyer", type: "malware", severity: "critical", description: "Purpose-built ICS malware that caused Ukraine power outage in Dec 2016" },
    { id: "stuxnet", label: "Stuxnet", type: "malware", severity: "critical", description: "First known cyber weapon targeting Iranian nuclear centrifuges, discovered 2010" },
    { id: "eternalblue", label: "EternalBlue (MS17-010)", type: "vulnerability", severity: "critical", description: "SMBv1 remote code execution exploit, leaked from NSA by Shadow Brokers" },
    { id: "log4shell", label: "Log4Shell (CVE-2021-44228)", type: "vulnerability", severity: "critical", description: "Critical RCE in Apache Log4j, CVSS 10.0, massively exploited in the wild" },
    { id: "zerologon", label: "Zerologon (CVE-2020-1472)", type: "vulnerability", severity: "critical", description: "Netlogon privilege escalation enabling instant domain admin compromise" },
    { id: "proxylogon", label: "ProxyLogon (CVE-2021-26855)", type: "vulnerability", severity: "critical", description: "Exchange Server SSRF enabling pre-auth RCE, mass exploitation by multiple actors" },
    { id: "moveit", label: "MOVEit (CVE-2023-34362)", type: "vulnerability", severity: "critical", description: "SQL injection in MOVEit Transfer, exploited by Cl0p for mass data theft" },
    { id: "energy", label: "Energy Sector", type: "target", severity: "high", description: "Power grids, oil & gas, nuclear facilities" },
    { id: "finance", label: "Financial Services", type: "target", severity: "high", description: "Banks, SWIFT network, crypto exchanges, payment processors" },
    { id: "gov", label: "Government Agencies", type: "target", severity: "critical", description: "Federal civilian, intelligence, and state/local government" },
    { id: "healthcare", label: "Healthcare", type: "target", severity: "high", description: "Hospitals, pharmaceutical companies, biomedical research" },
    { id: "defense", label: "Defense Industrial Base", type: "target", severity: "critical", description: "Military contractors, weapons systems, classified networks" },
    { id: "tech", label: "Technology Sector", type: "target", severity: "high", description: "Software vendors, cloud providers, semiconductor companies" },
    { id: "ip1", label: "185.141.63.0/24", type: "infrastructure", severity: "medium", description: "Known APT28 C2 subnet, Eastern Europe" },
    { id: "ip2", label: "91.219.236.0/24", type: "infrastructure", severity: "medium", description: "Lazarus Group staging infrastructure" },
    { id: "ip3", label: "avsvmcloud[.]com", type: "infrastructure", severity: "critical", description: "Primary SUNBURST C2 domain" },
    { id: "ip4", label: "45.129.229.0/24", type: "infrastructure", severity: "medium", description: "Sandworm operational relay infrastructure" },
    // Crypto crime entities
    { id: "ronin", label: "Ronin Bridge Hack", type: "malware", severity: "critical", description: "$625M stolen from Axie Infinity's Ronin bridge via compromised validator keys, March 2022" },
    { id: "bybit", label: "Bybit Exploit", type: "malware", severity: "critical", description: "$1.5B stolen from Bybit exchange in largest single crypto heist in history, Feb 2025" },
    { id: "tornado", label: "Tornado Cash", type: "infrastructure", severity: "high", description: "Decentralized crypto mixer used to launder $7B+, sanctioned by OFAC Aug 2022" },
    { id: "sinbad", label: "Sinbad.io Mixer", type: "infrastructure", severity: "high", description: "Crypto mixing service favored by Lazarus Group, sanctioned and seized Nov 2023" },
    { id: "defi", label: "DeFi Protocols", type: "target", severity: "high", description: "Decentralized finance platforms — smart contract exploits, flash loan attacks, bridge vulnerabilities" },
    { id: "crypto_ex", label: "Crypto Exchanges", type: "target", severity: "high", description: "Centralized exchanges targeted for hot wallet theft, API key compromise, and insider threats" },
    { id: "tradertraitor", label: "TraderTraitor", type: "malware", severity: "high", description: "DPRK malware delivered via fake crypto job offers targeting blockchain developers" },
    { id: "clipper", label: "Crypto Clipper", type: "malware", severity: "medium", description: "Clipboard-hijacking malware that swaps crypto wallet addresses during transactions" },
  ],
  links: [
    { source: "apt28", target: "cobaltstrike", relation: "uses" },
    { source: "apt28", target: "zerologon", relation: "exploits" },
    { source: "apt28", target: "gov", relation: "targets" },
    { source: "apt28", target: "defense", relation: "targets" },
    { source: "apt28", target: "ip1", relation: "operates" },
    { source: "apt28", target: "proxylogon", relation: "exploits" },
    { source: "apt29", target: "solarwinds", relation: "deployed" },
    { source: "apt29", target: "cobaltstrike", relation: "uses" },
    { source: "apt29", target: "gov", relation: "targets" },
    { source: "apt29", target: "tech", relation: "targets" },
    { source: "apt29", target: "ip3", relation: "operates" },
    { source: "apt29", target: "proxylogon", relation: "exploits" },
    { source: "lazarus", target: "wannacry", relation: "deployed" },
    { source: "lazarus", target: "finance", relation: "targets" },
    { source: "lazarus", target: "healthcare", relation: "targets" },
    { source: "lazarus", target: "eternalblue", relation: "exploits" },
    { source: "lazarus", target: "ip2", relation: "operates" },
    { source: "lazarus", target: "tech", relation: "targets" },
    { source: "apt41", target: "cobaltstrike", relation: "uses" },
    { source: "apt41", target: "log4shell", relation: "exploits" },
    { source: "apt41", target: "finance", relation: "targets" },
    { source: "apt41", target: "healthcare", relation: "targets" },
    { source: "apt41", target: "emotet", relation: "distributes" },
    { source: "apt41", target: "tech", relation: "targets" },
    { source: "apt41", target: "moveit", relation: "exploits" },
    { source: "sandworm", target: "notpetya", relation: "deployed" },
    { source: "sandworm", target: "blackenergy", relation: "uses" },
    { source: "sandworm", target: "industroyer", relation: "deployed" },
    { source: "sandworm", target: "energy", relation: "targets" },
    { source: "sandworm", target: "gov", relation: "targets" },
    { source: "sandworm", target: "eternalblue", relation: "exploits" },
    { source: "sandworm", target: "ip4", relation: "operates" },
    { source: "kimsuky", target: "gov", relation: "targets" },
    { source: "kimsuky", target: "defense", relation: "targets" },
    { source: "kimsuky", target: "cobaltstrike", relation: "uses" },
    { source: "wannacry", target: "eternalblue", relation: "exploits" },
    { source: "notpetya", target: "eternalblue", relation: "exploits" },
    { source: "emotet", target: "finance", relation: "targets" },
    { source: "emotet", target: "healthcare", relation: "targets" },
    { source: "solarwinds", target: "gov", relation: "compromised" },
    { source: "solarwinds", target: "tech", relation: "compromised" },
    // Crypto crime links
    { source: "lazarus", target: "ronin", relation: "executed" },
    { source: "lazarus", target: "bybit", relation: "executed" },
    { source: "lazarus", target: "tradertraitor", relation: "deployed" },
    { source: "lazarus", target: "tornado", relation: "launders_via" },
    { source: "lazarus", target: "sinbad", relation: "launders_via" },
    { source: "lazarus", target: "defi", relation: "targets" },
    { source: "lazarus", target: "crypto_ex", relation: "targets" },
    { source: "apt41", target: "defi", relation: "targets" },
    { source: "apt41", target: "crypto_ex", relation: "targets" },
    { source: "apt41", target: "clipper", relation: "distributes" },
    { source: "ronin", target: "tornado", relation: "laundered_via" },
    { source: "tradertraitor", target: "crypto_ex", relation: "targets" },
    { source: "tradertraitor", target: "defi", relation: "targets" },
    { source: "bybit", target: "sinbad", relation: "laundered_via" },
  ],
};

/* ═══ MITRE ATT&CK KILL CHAIN DATA ═══ */
const KILL_CHAIN_PHASES = [
  { id: "recon", label: "Reconnaissance", short: "RECON", icon: "\u{1F50D}", color: "#6366f1", desc: "Gathering information to plan future operations" },
  { id: "weaponize", label: "Weaponization", short: "WEAPON", icon: "\u2692\uFE0F", color: "#8b5cf6", desc: "Creating malicious payloads and delivery mechanisms" },
  { id: "deliver", label: "Delivery", short: "DELIVER", icon: "\u{1F4E8}", color: "#a855f7", desc: "Transmitting weaponized payload to target environment" },
  { id: "exploit", label: "Exploitation", short: "EXPLOIT", icon: "\u{1F4A5}", color: "#d946ef", desc: "Triggering vulnerability to gain initial code execution" },
  { id: "install", label: "Installation", short: "INSTALL", icon: "\u{1F527}", color: "#ec4899", desc: "Establishing persistent backdoor or implant" },
  { id: "c2", label: "Command & Control", short: "C2", icon: "\u{1F4E1}", color: "#f43f5e", desc: "Opening communication channel for remote control" },
  { id: "actions", label: "Actions on Objectives", short: "ACTIONS", icon: "\u{1F3AF}", color: "#ff3e3e", desc: "Achieving mission goals: exfil, destroy, or persist" },
];

const ACTOR_KILL_CHAINS = {
  apt28: {
    recon: { ttps: ["T1598 - Phishing for Information", "T1593 - Search Open Websites"], tools: ["Shodan", "LinkedIn scraping"], desc: "Extensive OSINT and targeted credential phishing of government personnel" },
    weaponize: { ttps: ["T1587.001 - Develop Malware", "T1588.002 - Obtain Tool (Cobalt Strike)"], tools: ["Custom X-Agent", "Cobalt Strike"], desc: "Custom RAT development combined with commodity C2 frameworks" },
    deliver: { ttps: ["T1566.001 - Spearphishing Attachment", "T1566.002 - Spearphishing Link"], tools: ["Weaponized Office docs", "OAuth phishing"], desc: "Highly targeted spearphishing with tailored lures mimicking trusted orgs" },
    exploit: { ttps: ["T1190 - Exploit Public-Facing App", "T1068 - Privilege Escalation"], tools: ["Zerologon", "ProxyLogon"], desc: "Rapid adoption of newly disclosed CVEs, often within 24-48 hours" },
    install: { ttps: ["T1547.001 - Registry Run Keys", "T1053.005 - Scheduled Task"], tools: ["X-Tunnel", "Sedkit"], desc: "Multiple persistence mechanisms for redundancy across reboots" },
    c2: { ttps: ["T1071.001 - Web Protocols", "T1573 - Encrypted Channel"], tools: ["HTTPS C2", "Tor relays"], desc: "Encrypted C2 over HTTPS mimicking legitimate traffic patterns" },
    actions: { ttps: ["T1041 - Exfiltration Over C2", "T1485 - Data Destruction"], tools: ["Custom exfil tools"], desc: "Political intelligence collection, election interference, occasional destructive ops" },
  },
  apt29: {
    recon: { ttps: ["T1598 - Phishing for Information", "T1595 - Active Scanning"], tools: ["Custom scanners"], desc: "Patient reconnaissance over months, mapping supply chain dependencies" },
    weaponize: { ttps: ["T1195.002 - Compromise Software Supply Chain"], tools: ["SUNBURST implant", "TEARDROP"], desc: "Sophisticated supply chain compromise via trojanized software updates" },
    deliver: { ttps: ["T1195 - Supply Chain Compromise", "T1566 - Phishing"], tools: ["SolarWinds Orion updates"], desc: "Delivery via trusted vendor update channels, bypassing all perimeter controls" },
    exploit: { ttps: ["T1190 - Exploit Public-Facing App", "T1078 - Valid Accounts"], tools: ["ProxyLogon", "Stolen OAuth tokens"], desc: "Leveraging trusted credentials and cloud service misconfigurations" },
    install: { ttps: ["T1574 - DLL Hijacking", "T1543 - System Services"], tools: ["SUNBURST DLL", "Cobalt Strike"], desc: "DLL sideloading into legitimate processes for stealth persistence" },
    c2: { ttps: ["T1071.004 - DNS", "T1102 - Web Service"], tools: ["DNS-based C2", "avsvmcloud.com"], desc: "Covert DNS-tunneled C2 with domain generation algorithms" },
    actions: { ttps: ["T1114 - Email Collection", "T1005 - Data from Local System"], tools: ["Custom exfil"], desc: "Long-term intelligence collection from government email and cloud systems" },
  },
  lazarus: {
    recon: { ttps: ["T1593 - Search Open Websites", "T1592 - Gather Victim Info"], tools: ["Social media recon", "Job posting lures"], desc: "Research target financial institutions and crypto platforms for maximum ROI" },
    weaponize: { ttps: ["T1587.001 - Develop Malware", "T1204 - User Execution"], tools: ["Custom RATs", "Trojanized apps"], desc: "Weaponized job offers and cryptocurrency trading applications" },
    deliver: { ttps: ["T1566 - Phishing", "T1189 - Drive-by Compromise"], tools: ["Fake job offers", "Watering holes"], desc: "Social engineering via fake recruiter personas on LinkedIn" },
    exploit: { ttps: ["T1190 - Exploit Public-Facing App", "T1068 - Privilege Escalation"], tools: ["EternalBlue", "Browser zero-days"], desc: "Exploitation of both known and zero-day vulnerabilities" },
    install: { ttps: ["T1547 - Boot/Logon Autostart", "T1543 - System Services"], tools: ["FALLCHILL", "Manuscrypt"], desc: "Custom backdoors with anti-analysis and VM-detection capabilities" },
    c2: { ttps: ["T1071 - Application Layer Protocol", "T1090 - Proxy"], tools: ["Multi-hop proxies", "Custom protocols"], desc: "Layered proxy networks routing through compromised servers globally" },
    actions: { ttps: ["T1657 - Financial Theft", "T1486 - Data Encrypted for Impact"], tools: ["SWIFT manipulation", "WannaCry"], desc: "Cryptocurrency theft, SWIFT fraud, and destructive ransomware for revenue generation" },
  },
  apt41: {
    recon: { ttps: ["T1595 - Active Scanning", "T1592 - Gather Victim Info"], tools: ["Nmap", "Custom scanners"], desc: "Broad scanning for vulnerable internet-facing applications at scale" },
    weaponize: { ttps: ["T1587 - Develop Capabilities", "T1588 - Obtain Capabilities"], tools: ["Cobalt Strike", "Custom loaders"], desc: "Blends custom malware with commodity tools for operational flexibility" },
    deliver: { ttps: ["T1190 - Exploit Public-Facing App", "T1195 - Supply Chain"], tools: ["Log4Shell", "MOVEit exploit"], desc: "Mass exploitation of zero-days in enterprise software within hours of disclosure" },
    exploit: { ttps: ["T1190 - Exploit Public-Facing App"], tools: ["Log4Shell", "ProxyLogon", "MOVEit"], desc: "Specialized in rapid weaponization of newly disclosed vulnerabilities" },
    install: { ttps: ["T1574 - Hijack Execution Flow", "T1055 - Process Injection"], tools: ["ShadowPad", "Winnti"], desc: "Modular implants with plugin architecture for post-exploitation flexibility" },
    c2: { ttps: ["T1071 - App Layer Protocol", "T1572 - Protocol Tunneling"], tools: ["ShadowPad C2", "DNS tunneling"], desc: "Sophisticated C2 infrastructure with fast-flux DNS and CDN fronting" },
    actions: { ttps: ["T1005 - Data from Local System", "T1657 - Financial Theft"], tools: ["Custom exfil tools"], desc: "Dual-purpose: state espionage + cybercrime for personal financial gain" },
  },
  sandworm: {
    recon: { ttps: ["T1595 - Active Scanning", "T1590 - Gather Victim Network Info"], tools: ["Network mapping tools"], desc: "Detailed mapping of industrial control system networks and SCADA environments" },
    weaponize: { ttps: ["T1587.001 - Develop Malware"], tools: ["BlackEnergy", "Industroyer", "NotPetya"], desc: "Purpose-built ICS/SCADA malware designed for destructive physical impact" },
    deliver: { ttps: ["T1566 - Phishing", "T1195 - Supply Chain"], tools: ["Spearphishing", "M.E.Doc update"], desc: "Targeted delivery to energy sector via phishing; mass delivery via supply chain" },
    exploit: { ttps: ["T1190 - Public-Facing App", "T1210 - Exploitation of Remote Services"], tools: ["EternalBlue", "ICS protocols"], desc: "Exploitation of both IT and OT/ICS vulnerabilities in critical infrastructure" },
    install: { ttps: ["T1543 - System Services", "T1053 - Scheduled Task"], tools: ["Industroyer modules", "VPNFilter"], desc: "Persistent implants in both IT networks and industrial control systems" },
    c2: { ttps: ["T1071 - App Layer Protocol", "T1090 - Proxy"], tools: ["Tor-based C2", "Operational relays"], desc: "Covert C2 through Tor and compromised routers, relay infrastructure in Moldova" },
    actions: { ttps: ["T1485 - Data Destruction", "T0831 - Manipulation of Control"], tools: ["KillDisk", "Industroyer"], desc: "Destructive operations: power grid disruption, wipers, infrastructure sabotage" },
  },
  kimsuky: {
    recon: { ttps: ["T1598 - Phishing for Information", "T1593 - Search Open Websites"], tools: ["Google dorking", "Social media"], desc: "Extensive social engineering research on think tank personnel and academics" },
    weaponize: { ttps: ["T1587.001 - Develop Malware", "T1588.002 - Obtain Tool"], tools: ["BabyShark", "Cobalt Strike"], desc: "Mix of custom reconnaissance malware and commodity tools" },
    deliver: { ttps: ["T1566.001 - Spearphishing Attachment"], tools: ["Fake conference invites", "Weaponized docs"], desc: "Highly convincing fake conference invitations and research collaboration requests" },
    exploit: { ttps: ["T1204 - User Execution", "T1059 - Command and Scripting"], tools: ["Macro-enabled docs", "HWP exploits"], desc: "Relies heavily on social engineering and document macro execution" },
    install: { ttps: ["T1547 - Boot/Logon Autostart", "T1053 - Scheduled Task"], tools: ["BabyShark", "AppleSeed"], desc: "Lightweight persistent backdoors for long-term credential collection" },
    c2: { ttps: ["T1071.001 - Web Protocols", "T1102 - Web Service"], tools: ["Blogs", "Cloud services"], desc: "C2 via legitimate cloud services and personal blogs to evade detection" },
    actions: { ttps: ["T1114 - Email Collection", "T1056 - Input Capture"], tools: ["Keyloggers", "Browser stealers"], desc: "Intelligence collection focused on foreign policy, nuclear, and defense topics" },
  },
};

/* ═══ HEATMAP COUNTRY DATA ═══ */
const COUNTRY_THREAT_DATA = [
  { id: "russia", name: "Russia", lat: 55.75, lng: 37.62, actors: ["APT28", "APT29", "Sandworm"], threat_level: 5, attacks: 847, description: "Primary origin of state-sponsored destructive cyber operations and espionage campaigns targeting Western governments and critical infrastructure" },
  { id: "china", name: "China", lat: 39.9, lng: 116.4, actors: ["APT41", "Volt Typhoon", "APT10"], threat_level: 5, attacks: 723, description: "Massive-scale cyber espionage apparatus targeting IP theft, defense secrets, and pre-positioning in critical infrastructure" },
  { id: "nkorea", name: "North Korea", lat: 39.02, lng: 125.75, actors: ["Lazarus", "Kimsuky", "Andariel"], threat_level: 4, attacks: 412, description: "State-sponsored financial cybercrime generating revenue for weapons programs; espionage targeting defense and nuclear intelligence" },
  { id: "iran", name: "Iran", lat: 35.69, lng: 51.39, actors: ["APT33", "APT35", "MuddyWater"], threat_level: 4, attacks: 298, description: "Disruptive and destructive operations targeting regional adversaries, energy sector, and financial institutions" },
  { id: "usa", name: "United States", lat: 38.9, lng: -77.04, actors: ["Equation Group (attr.)"], threat_level: 2, attacks: 56, description: "Primary target nation; also attributed origin of Stuxnet and Equation Group operations" },
  { id: "ukraine", name: "Ukraine", lat: 50.45, lng: 30.52, actors: [], threat_level: 1, attacks: 3, description: "Primary target of Russian cyber operations; power grid attacks, NotPetya origin point" },
  { id: "israel", name: "Israel", lat: 31.77, lng: 35.23, actors: ["Unit 8200 (attr.)"], threat_level: 3, attacks: 89, description: "Advanced offensive cyber capabilities; co-attributed with Stuxnet operation" },
  { id: "vietnam", name: "Vietnam", lat: 21.03, lng: 105.85, actors: ["APT32 (OceanLotus)"], threat_level: 2, attacks: 67, description: "Regional cyber espionage targeting neighboring governments and dissidents" },
  { id: "india", name: "India", lat: 28.61, lng: 77.21, actors: ["SideWinder"], threat_level: 2, attacks: 45, description: "Regional operations targeting Pakistan and China-aligned entities" },
  { id: "turkey", name: "Turkey", lat: 39.93, lng: 32.86, actors: ["StrongPity"], threat_level: 1, attacks: 28, description: "Surveillance-focused operations targeting Kurdish and regional opposition" },
];

/* ═══ TIMELINE EVENTS ═══ */
const TIMELINE_EVENTS = [
  { date: "2010-06", title: "Stuxnet Discovered", actor: "Unknown (US/Israel attr.)", severity: "critical", description: "First cyber weapon discovered targeting Iranian nuclear centrifuges. Destroyed ~1,000 uranium enrichment centrifuges at Natanz.", type: "malware" },
  { date: "2015-12", title: "Ukraine Power Grid Attack", actor: "Sandworm", severity: "critical", description: "BlackEnergy malware causes first confirmed cyber-induced power outage. 230K customers affected in western Ukraine.", type: "attack" },
  { date: "2016-12", title: "Industroyer Deployed", actor: "Sandworm", severity: "critical", description: "Second Ukraine grid attack using purpose-built ICS malware targeting transmission substations in Kyiv.", type: "attack" },
  { date: "2017-04", title: "Shadow Brokers Leak", actor: "Shadow Brokers", severity: "critical", description: "NSA exploit toolkit leaked publicly including EternalBlue. Enabled WannaCry and NotPetya within weeks.", type: "vulnerability" },
  { date: "2017-05", title: "WannaCry Pandemic", actor: "Lazarus Group", severity: "critical", description: "Global ransomware: 200K+ systems, 150 countries. NHS hospitals diverted patients. First nation-state ransomware at scale.", type: "malware" },
  { date: "2017-06", title: "NotPetya Released", actor: "Sandworm", severity: "critical", description: "Destructive wiper causes $10B+ global damage. Most economically destructive cyberattack in history.", type: "malware" },
  { date: "2020-09", title: "Zerologon Published", actor: "Multiple", severity: "critical", description: "CVE-2020-1472: instant domain admin via Netlogon. Adopted by APT28 and ransomware groups within days.", type: "vulnerability" },
  { date: "2020-12", title: "SolarWinds Discovered", actor: "APT29", severity: "critical", description: "SUNBURST supply chain compromise of 18,000+ orgs including US Treasury, Commerce, DHS. Nine months undetected.", type: "attack" },
  { date: "2021-03", title: "ProxyLogon Mass Exploitation", actor: "Multiple (10+ groups)", severity: "critical", description: "Exchange zero-days exploited globally within hours. 250,000+ servers compromised.", type: "vulnerability" },
  { date: "2021-12", title: "Log4Shell (CVE-2021-44228)", actor: "Multiple", severity: "critical", description: "Critical Log4j RCE, CVSS 10.0. Exploitation within hours of disclosure. Still exploited in unpatched systems.", type: "vulnerability" },
  { date: "2023-06", title: "MOVEit Mass Exploitation", actor: "Cl0p / APT41", severity: "critical", description: "SQL injection exploited for mass data theft. 2,500+ orgs, 66M+ individuals affected.", type: "attack" },
  { date: "2024-02", title: "Volt Typhoon Exposed", actor: "China (PRC attr.)", severity: "critical", description: "Chinese pre-positioning in US critical infrastructure. Living-off-the-land in water, energy, telecom.", type: "attack" },
  { date: "2025-01", title: "AI-Augmented Phishing Surge", actor: "Multiple", severity: "high", description: "LLM-generated spear phishing shows 300% higher success. Deepfake voice used in CEO fraud.", type: "attack" },
  { date: "2022-03", title: "Ronin Bridge Heist ($625M)", actor: "Lazarus Group", severity: "critical", description: "Largest DeFi hack at the time. Lazarus compromised 5 of 9 validator keys on Axie Infinity's Ronin bridge. Funds laundered through Tornado Cash.", type: "attack" },
  { date: "2025-02", title: "Bybit Exchange Hack ($1.5B)", actor: "Lazarus Group", severity: "critical", description: "Largest single crypto theft in history. DPRK-attributed hot wallet compromise of Bybit exchange. Laundered via Sinbad mixer and cross-chain hops.", type: "attack" },
];

const ALERT_TICKER = [
  "CRITICAL \u2014 APT29 probing federal cloud tenants via OAuth token theft \u2014 CISA Alert AA-2026-081",
  "HIGH \u2014 New Emotet variant with polymorphic packer in healthcare phishing wave \u2014 14K+ targets",
  "CRITICAL \u2014 Sandworm infra shift \u2014 12 new C2 domains registered Moldova/Romania",
  "HIGH \u2014 Log4Shell resurge targeting unpatched VMware Horizon \u2014 patch immediately",
  "CRITICAL \u2014 Zero-day Ivanti Connect Secure (CVE-2026-0188) active exploitation by Chinese APT",
  "MEDIUM \u2014 Kimsuky credential harvesting targeting defense think tanks via fake conference invites",
  "CRITICAL \u2014 CISA adds 6 CVEs to KEV catalog \u2014 72hr patch deadline",
  "HIGH \u2014 Lazarus $140M DeFi heist via flash loan exploit chain",
  "CRITICAL \u2014 DPRK wallet cluster 0x4f3a... moving $23M through new Tornado Cash fork \u2014 Chainalysis flagged",
];

/* ═══ C5ISR DOMAIN DATA ═══ */
const C5ISR_DOMAINS = [
  {
    id: "command", label: "Command", short: "C1", icon: "\u2605", color: "#ff3e3e",
    description: "Strategic and operational decision-making authority, battle management, and mission command systems",
    status: "ELEVATED", statusColor: "#f59e0b",
    assets: [
      { name: "Joint Operations Center", status: "ACTIVE", detail: "Real-time battlespace awareness and decision support" },
      { name: "JFHQ-DODIN", status: "ACTIVE", detail: "Joint Force HQ for DoD Information Network defense" },
      { name: "USCYBERCOM", status: "ELEVATED", detail: "Unified combatant command for cyberspace operations" },
    ],
    threats: ["APT28 targeting C2 infrastructure", "Deepfake disruption of command channels"],
    connections: ["control", "communications", "intelligence"],
  },
  {
    id: "control", label: "Control", short: "C2", icon: "\u2318", color: "#f97316",
    description: "Systems and processes for planning, directing, and coordinating forces and operations",
    status: "NOMINAL", statusColor: "#10b981",
    assets: [
      { name: "GCCS-J", status: "ACTIVE", detail: "Global Command and Control System - Joint" },
      { name: "JADC2", status: "ACTIVE", detail: "Joint All-Domain Command and Control initiative" },
      { name: "ABMS", status: "TESTING", detail: "Advanced Battle Management System" },
    ],
    threats: ["Supply chain compromise of C2 software", "GPS spoofing affecting control systems"],
    connections: ["command", "computers", "communications"],
  },
  {
    id: "communications", label: "Communications", short: "C3", icon: "\u{1F4E1}", color: "#f59e0b",
    description: "Secure tactical and strategic communications networks, SATCOM, radio, and data links",
    status: "DEGRADED", statusColor: "#ff3e3e",
    assets: [
      { name: "MILSATCOM", status: "ACTIVE", detail: "Military Satellite Communications constellation" },
      { name: "JTRS", status: "ACTIVE", detail: "Joint Tactical Radio System, software-defined radio" },
      { name: "Link 16", status: "DEGRADED", detail: "Tactical data link — interference detected in EUCOM AOR" },
      { name: "SIPRNET", status: "ACTIVE", detail: "Secret Internet Protocol Router Network" },
    ],
    threats: ["Russian jamming operations in Baltic region", "Fiber optic cable sabotage in Northern Europe"],
    connections: ["command", "control", "surveillance"],
  },
  {
    id: "computers", label: "Computers", short: "C4", icon: "\u{1F5A5}\uFE0F", color: "#10b981",
    description: "IT infrastructure, data processing, cloud platforms, networks, and automated systems",
    status: "ELEVATED", statusColor: "#f59e0b",
    assets: [
      { name: "DISA Cloud", status: "ACTIVE", detail: "Defense Information Systems Agency cloud infrastructure" },
      { name: "NIPRNET", status: "ACTIVE", detail: "Non-classified Internet Protocol Router Network" },
      { name: "DoDIN", status: "ELEVATED", detail: "DoD Information Network — active threat hunting" },
      { name: "Zero Trust Architecture", status: "DEPLOYING", detail: "DoD-wide zero trust implementation in progress" },
    ],
    threats: ["Log4Shell in unpatched DoD systems", "Volt Typhoon pre-positioning in IT infrastructure"],
    connections: ["control", "cyber", "intelligence"],
  },
  {
    id: "cyber", label: "Cyber", short: "C5", icon: "\u{1F6E1}\uFE0F", color: "#3b82f6",
    description: "Offensive and defensive cyberspace operations, network defense, and threat hunting",
    status: "CRITICAL", statusColor: "#ff3e3e",
    assets: [
      { name: "Cyber Mission Force", status: "ACTIVE", detail: "133 cyber teams conducting offensive/defensive ops" },
      { name: "CNMF", status: "ACTIVE", detail: "Cyber National Mission Force — hunt forward operations" },
      { name: "DIB CS Program", status: "ELEVATED", detail: "Defense Industrial Base Cybersecurity program" },
      { name: "DC3", status: "ACTIVE", detail: "DoD Cyber Crime Center — forensics and analysis" },
    ],
    threats: ["APT29 OAuth token theft targeting federal cloud", "Zero-day CVE-2026-0188 in VPN appliances", "AI-augmented phishing surge"],
    connections: ["computers", "intelligence", "reconnaissance"],
  },
  {
    id: "intelligence", label: "Intelligence", short: "I", icon: "\u{1F441}\uFE0F", color: "#8b5cf6",
    description: "All-source intelligence: SIGINT, HUMINT, OSINT, GEOINT, MASINT fusion and analysis",
    status: "ACTIVE", statusColor: "#10b981",
    assets: [
      { name: "NSA/CSS", status: "ACTIVE", detail: "Signals intelligence and cybersecurity operations" },
      { name: "NGA", status: "ACTIVE", detail: "Geospatial intelligence analysis and mapping" },
      { name: "DIA", status: "ACTIVE", detail: "Defense Intelligence Agency — all-source military intel" },
      { name: "OSINT Center", status: "ACTIVE", detail: "Open source intelligence collection and analysis" },
    ],
    threats: ["Kimsuky targeting intelligence community think tanks", "HUMINT compromise via social engineering"],
    connections: ["cyber", "surveillance", "reconnaissance", "command"],
  },
  {
    id: "surveillance", label: "Surveillance", short: "S", icon: "\u{1F4F7}", color: "#ec4899",
    description: "Persistent monitoring: satellite imagery, sensor networks, signals collection, and pattern-of-life analysis",
    status: "NOMINAL", statusColor: "#10b981",
    assets: [
      { name: "NRO Constellation", status: "ACTIVE", detail: "National Reconnaissance Office satellite systems" },
      { name: "SBIRS", status: "ACTIVE", detail: "Space-Based Infrared System — missile warning" },
      { name: "Ground-Based Sensors", status: "ACTIVE", detail: "Distributed radar and EW sensor networks" },
      { name: "Maritime Domain Awareness", status: "ACTIVE", detail: "Vessel tracking, AIS, and undersea surveillance" },
    ],
    threats: ["Anti-satellite weapons testing by adversaries", "Sensor network spoofing"],
    connections: ["intelligence", "reconnaissance", "communications"],
  },
  {
    id: "reconnaissance", label: "Reconnaissance", short: "R", icon: "\u{1F50D}", color: "#06b6d4",
    description: "Active information gathering: ISR platforms, drone operations, cyber reconnaissance, and scout missions",
    status: "ACTIVE", statusColor: "#10b981",
    assets: [
      { name: "RQ-4 Global Hawk", status: "ACTIVE", detail: "High-altitude, long-endurance ISR UAS" },
      { name: "MQ-9 Reaper", status: "ACTIVE", detail: "Medium-altitude armed ISR platform" },
      { name: "U-2 Dragon Lady", status: "ACTIVE", detail: "High-altitude reconnaissance aircraft" },
      { name: "Hunt Forward Teams", status: "DEPLOYED", detail: "CNMF teams conducting partner nation network defense" },
    ],
    threats: ["UAS jamming and counter-drone operations", "Counter-reconnaissance by adversary CI"],
    connections: ["intelligence", "surveillance", "cyber"],
  },
];

const C5ISR_CROSS_DOMAIN_THREATS = [
  { id: "t1", name: "Russian Multi-Domain Operations", severity: "critical", domains: ["cyber", "communications", "intelligence", "command"], description: "Coordinated Russian operations combining cyber attacks on C2 infrastructure with electronic warfare jamming of NATO communications, supported by intelligence operations targeting decision-makers.", actors: ["APT28", "Sandworm"] },
  { id: "t2", name: "Chinese Infrastructure Pre-Positioning", severity: "critical", domains: ["cyber", "computers", "communications", "reconnaissance"], description: "Volt Typhoon campaign establishing persistent access across US critical infrastructure IT/OT networks for potential disruption during Taiwan contingency.", actors: ["Volt Typhoon", "APT41"] },
  { id: "t3", name: "Supply Chain Weaponization", severity: "high", domains: ["computers", "cyber", "control"], description: "Nation-state actors compromising software supply chains to implant backdoors in C2 and IT systems used across military and intelligence community.", actors: ["APT29", "APT41"] },
  { id: "t4", name: "Space Domain Threats", severity: "high", domains: ["surveillance", "communications", "reconnaissance"], description: "Adversary development of anti-satellite capabilities, orbital debris weapons, and ground-based laser dazzling threatening ISR and SATCOM constellations.", actors: ["Russia", "China"] },
  { id: "t5", name: "AI-Enabled Deception Operations", severity: "high", domains: ["intelligence", "command", "cyber"], description: "LLM-generated disinformation, deepfake targeting of commanders, and AI-augmented social engineering campaigns degrading decision-making integrity.", actors: ["Multiple"] },
];

const TYPE_CONFIG = {
  actor: { color: "#ff3e3e", icon: "\u{1F464}", label: "Threat Actors" },
  malware: { color: "#a855f7", icon: "\u{1F9A0}", label: "Malware" },
  vulnerability: { color: "#f59e0b", icon: "\u26A1", label: "Vulnerabilities" },
  target: { color: "#3b82f6", icon: "\u{1F3AF}", label: "Targets" },
  infrastructure: { color: "#10b981", icon: "\u{1F310}", label: "Infrastructure" },
};
const SEVERITY_COLORS = { critical: "#ff3e3e", high: "#f59e0b", medium: "#3b82f6", low: "#10b981" };
const EVENT_COLORS = { malware: "#a855f7", attack: "#ff3e3e", vulnerability: "#f59e0b" };

/* ═══════════════════════════════════════════
   CYBER INCIDENTS DATABASE - FROM CSV
   ═══════════════════════════════════════════ */
const CYBER_INCIDENTS = [
  // APT28 Incidents
  { id: "apt28_burisma", actor: "apt28", date: "2020-01-13", title: "Targeting of Burisma", country: "Ukraine", victims: "Burisma Holdings", type: "Espionage", severity: "high", category: "Private sector", description: "Russian APT28 hackers compromised Ukrainian gas company Burisma whose board included Joe Biden's son. Part of disinformation campaign surrounding 2020 elections." },
  { id: "apt28_austria", actor: "apt28", date: "2020-02-13", title: "Attack on Austrian Foreign Ministry", country: "Austria", victims: "Austrian Foreign Ministry", type: "Espionage", severity: "high", category: "Government", description: "Weeks-long Turla/APT28 attack on Austria's diplomatic infrastructure. Likely targeting diplomatic communications and foreign policy intelligence." },
  { id: "apt28_phishing", actor: "apt28", date: "2020-03-20", title: "Global Phishing Campaign", country: "Multiple", victims: "Defense, Government, Civil society", type: "Espionage", severity: "high", category: "Multi-sector", description: "APT28 phishing campaigns stealing credentials from 200+ organizations including defense contractors and UAV manufacturers across US, UAE, and others." },
  { id: "apt28_zebrocy", actor: "apt28", date: "2020-03-13", title: "Targeted Zebrocy Malware Campaign", country: "Ukraine", victims: "Ukrainian government", type: "Espionage", severity: "high", category: "Government", description: "Hades/APT28 targeted Ukraine with coronavirus-themed phishing emails deploying Zebrocy backdoors during early COVID-19 pandemic." },
  { id: "apt28_azerbaijan", actor: "apt28", date: "2020-09-22", title: "Azerbaijani Government Networks Targeted", country: "Azerbaijan", victims: "Azerbaijani government", type: "Espionage", severity: "high", category: "Government", description: "APT28 campaign disguising Zebrocy malware as NATO training materials to target Azerbaijan government networks." },
  
  // Lazarus Group Incidents
  { id: "lazarus_wonacry", actor: "lazarus", date: "2017-05-15", title: "WannaCry Pandemic", country: "Global", victims: "200,000+ systems", type: "Malware", severity: "critical", category: "Multi-sector", description: "North Korean Lazarus Group deployed WannaCry ransomware globally. Affected 150+ countries, 200K+ systems. NHS hospitals diverted patients. First nation-state ransomware at scale." },
  { id: "lazarus_wannacry", actor: "lazarus", date: "2017-05-12", title: "WannaCry Initial Distribution", country: "Multiple", victims: "Global", type: "Malware", severity: "critical", category: "Multi-sector", description: "WannaCry uses EternalBlue exploit leaked by Shadow Brokers. Caused billions in damages, affected healthcare, manufacturing, telecom." },
  { id: "lazarus_defensecontractors", actor: "lazarus", date: "2020-08-19", title: "Targeting of U.S. Defense Contractors", country: "United States", victims: "U.S. defense contractors", type: "Espionage", severity: "high", category: "Government", description: "North Korean Lazarus used fake job postings from leading defense contractors on LinkedIn to install malicious data-gathering software targeting aerospace employees." },
  { id: "lazarus_atm", actor: "lazarus", date: "2020-08-26", title: "Automated Teller Machine Attacks", country: "39 countries", victims: "Global financial institutions", type: "Financial Theft", severity: "high", category: "Private sector", description: "Lazarus manipulated ATM transaction-processing software to initiate fraudulent cash-outs across 39 countries including Russia, India, Philippines, Brazil, Japan." },
  { id: "lazarus_isro", actor: "lazarus", date: "2019-11-07", title: "Indian Space Agency Compromise", country: "India", victims: "ISRO", type: "Espionage", severity: "high", category: "Government", description: "North Korean hackers compromised Indian Space Research Organization (ISRO) systems using DTrack RAT as part of broader assault on India's government IT." },
  { id: "lazarus_crypto_continued", actor: "lazarus", date: "2020-01-08", title: "Continued Cryptocurrency Targeting", country: "Global", victims: "Cryptocurrency exchanges", type: "Financial Theft", severity: "high", category: "Private sector", description: "Lazarus renewed attacks against unnamed cryptocurrency businesses. Attacks aimed at stealing cryptocurrency for financial gain enriching North Korean government." },
  
  // APT41 Incidents
  { id: "apt41_global_exploit", actor: "apt41", date: "2020-03-25", title: "Targeting of Over 75 Organizations", country: "Multiple", victims: "Global", type: "Espionage", severity: "high", category: "Multi-sector", description: "APT41 exploited three vulnerabilities at 75+ organizations across sectors and countries. One of most widespread attacks by Chinese threat actor in years." },
  { id: "apt41_citrix", actor: "apt41", date: "2020-03-25", title: "Citrix and Cisco Exploitation Campaign", country: "Multiple", victims: "Global enterprises", type: "Espionage", severity: "high", category: "Private sector", description: "APT41 mass exploitation of unpatched Citrix and Cisco vulnerabilities across multiple sectors and geographies." },
  { id: "apt41_videogame", actor: "apt41", date: "2020-05-21", title: "Asian Video Game Companies Targeted", country: "Taiwan, South Korea", victims: "Video game developers", type: "Espionage", severity: "high", category: "Private sector", description: "APT41/Winnti leveraged backdoors to compromise Taiwanese and South Korean video game companies' systems stealing trade secrets and proprietary tools." },
  
  // Sandworm Incidents
  { id: "sandworm_ukrainepower", actor: "sandworm", date: "2015-12-23", title: "Ukraine Power Grid Attack", country: "Ukraine", victims: "Ukrainian energy sector", type: "Sabotage", severity: "critical", category: "Private sector", description: "Sandworm's BlackEnergy malware caused first confirmed cyber-induced power outage. 230K customers affected in western Ukraine. Critical infrastructure breakthrough." },
  { id: "sandworm_industroyer", actor: "sandworm", date: "2016-12-17", title: "Industroyer Deployed Against Ukraine", country: "Ukraine", victims: "Ukrainian power transmission", type: "Sabotage", severity: "critical", category: "Private sector", description: "Second Ukraine grid attack using purpose-built ICS malware Industroyer targeting transmission substations in Kyiv. Caused widespread outages." },
  { id: "sandworm_notpetya", actor: "sandworm", date: "2017-06-27", title: "NotPetya Released", country: "Ukraine, Global", victims: "Global", type: "Malware", severity: "critical", category: "Multi-sector", description: "Destructive wiper malware causes $10B+ global damage. Most economically destructive cyberattack in history. Spread globally from Ukraine M.E.Doc supply chain." },
  { id: "sandworm_georgia", actor: "sandworm", date: "2019-10-28", title: "Large-Scale Attacks Against Georgia", country: "Georgia", victims: "Georgian government and civil", type: "Sabotage", severity: "high", category: "Government", description: "Sandworm carried out large-scale cyberattacks against Georgian government, courts, NGOs, media affecting critical services." },
  { id: "sandworm_exim", actor: "sandworm", date: "2020-05-28", title: "Exim Mail Server Exploitation", country: "Global", victims: "Email servers worldwide", type: "Espionage", severity: "high", category: "Private sector", description: "Sandworm exploited zero-day in Exim mail transfer agent used globally, granting remote code execution on email servers worldwide." },
  
  // Kimsuky Incidents
  { id: "kimsuky_unkgov", actor: "kimsuky", date: "2020-01-23", title: "U.S. Government Agency Spear-Phishing", country: "United States", victims: "U.S. government agency", type: "Espionage", severity: "high", category: "Government", description: "Konni Group (Kimsuky) attempted to trick unnamed U.S. government agency employees into installing malware via spear-phishing campaign." },
  { id: "kimsuky_who", actor: "kimsuky", date: "2020-04-02", title: "WHO Staff Email Phishing", country: "Global", victims: "World Health Organization", type: "Espionage", severity: "medium", category: "Civil society", description: "Iranian/North Korean hackers sent phishing emails to WHO employees masquerading as Google services during COVID-19 pandemic response coordination." },
  { id: "kimsuky_un", actor: "kimsuky", date: "2020-08-28", title: "UN Officials Targeted", country: "Global", victims: "UN officials", type: "Espionage", severity: "high", category: "Government", description: "North Korean Kimsuky launched spear-phishing campaign against UN officials. Malware disguised as UN security alerts targeting Security Council members." },
  
  // Iranian Actors
  { id: "iranian_water", actor: "apt28", date: "2020-05-07", title: "Israeli Water Utilities Attack", country: "Israel", victims: "Israeli water infrastructure", type: "Sabotage", severity: "high", category: "Private sector", description: "Iranian hackers sought to compromise Israeli water control systems and wastewater treatment. Attack detected and defeated, no water supply impact." },
  { id: "iranian_port", actor: "apt28", date: "2020-05-19", title: "Shahid Rajaee Port Disruption", country: "Iran", victims: "Port of Bandar Abbas", type: "Sabotage", severity: "high", category: "Private sector", description: "Israel retaliated against Iran attacks by targeting Iran's Shahid Rajaee Port in Strait of Hormuz, disrupting operations." },
  { id: "iranian_grid", actor: "apt28", date: "2020-01-09", title: "U.S. Power Grid Targeting", country: "United States", victims: "U.S. electrical grid", type: "Espionage", severity: "high", category: "Private sector", description: "Iranian APT33 targeted U.S. electric grid with password-spraying attacks. Only targeted IT side of networks, limited access demonstrated." },
  
  // Chinese Actors
  { id: "chinese_covid", actor: "apt41", date: "2020-07-21", title: "COVID-19 Vaccine Research Targeting", country: "Multiple", victims: "Vaccine research organizations", type: "Espionage", severity: "high", category: "Government", description: "Chinese hackers conducted espionage against hundreds of companies and research firms developing COVID-19 vaccines, stealing terabytes of data." },
  { id: "chinese_taiwan", actor: "apt41", date: "2020-08-19", title: "Taiwanese Government Targeting", country: "Taiwan", victims: "Taiwanese government", type: "Espionage", severity: "high", category: "Government", description: "BlackTech/APT40 exploited Taiwanese tech company vulnerabilities using Taidoor malware for far-reaching access to government accounts since 2018." },
  { id: "chinese_australiax", actor: "apt41", date: "2020-06-19", title: "Australian Government and Agencies", country: "Australia", victims: "Australian government and parliament", type: "Espionage", severity: "high", category: "Government", description: "Chinese government-attributed hackers targeted Australian agencies through Microsoft SharePoint exploit affecting government and civil society." },
  { id: "chinese_mitsubishi", actor: "apt41", date: "2020-01-20", title: "Mitsubishi Electric Hypersonic Missile Data", country: "Japan", victims: "Mitsubishi Electric", type: "Espionage", severity: "critical", category: "Private sector", description: "Bronze Butler used Trend Micro zero-day to breach Mitsubishi Electric. Stole specifications for Japan's hypersonic missile defense project." },
  
  // Russian Actors - General
  { id: "russian_solarwinds", actor: "apt29", date: "2020-12-13", title: "SolarWinds Supply Chain Compromise", country: "Multiple", victims: "18,000+ organizations", type: "Espionage", severity: "critical", category: "Multi-sector", description: "APT29 SUNBURST backdoor implanted in SolarWinds Orion. Compromised 18,000+ targets including US Treasury, Commerce, DHS. Nine months undetected." },
  { id: "russian_proxylogon", actor: "apt28", date: "2021-03-02", title: "ProxyLogon Mass Exploitation", country: "Multiple", victims: "250,000+ servers", type: "Exploitation", severity: "critical", category: "Multi-sector", description: "Exchange zero-day CVE-2021-26855 exploited globally within hours. 250,000+ servers compromised. Enabled by multiple threat actors." },
  { id: "russian_log4shell", actor: "apt29", date: "2021-12-09", title: "Log4Shell Critical Vulnerability", country: "Global", victims: "Millions of systems", type: "Vulnerability", severity: "critical", category: "Multi-sector", description: "Apache Log4j RCE vulnerability CVSS 10.0. Exploitation within hours of disclosure. Still exploited in unpatched systems years later." },
];

// Calculate incident statistics
const INCIDENT_STATS = {
  total: CYBER_INCIDENTS.length,
  by_actor: CYBER_INCIDENTS.reduce((acc, inc) => {
    acc[inc.actor] = (acc[inc.actor] || 0) + 1;
    return acc;
  }, {}),
  by_severity: CYBER_INCIDENTS.reduce((acc, inc) => {
    acc[inc.severity] = (acc[inc.severity] || 0) + 1;
    return acc;
  }, {}),
  by_type: CYBER_INCIDENTS.reduce((acc, inc) => {
    acc[inc.type] = (acc[inc.type] || 0) + 1;
    return acc;
  }, {}),
  unique_actors: [...new Set(CYBER_INCIDENTS.map(inc => inc.actor))].length,
  unique_countries: [...new Set(CYBER_INCIDENTS.map(inc => inc.country))].length,
};

/* ═══════════════════════════════════════════
   SIMPLIFIED WORLD MAP SVG PATHS
   ═══════════════════════════════════════════ */
// Simplified continent outlines for mercator-ish projection
const mapProject = (lat, lng, w, h) => {
  const x = ((lng + 180) / 360) * w;
  const latRad = (lat * Math.PI) / 180;
  const mercN = Math.log(Math.tan(Math.PI / 4 + latRad / 2));
  const y = h / 2 - (w * mercN) / (2 * Math.PI);
  return [x, y];
};

/* ═══════════════════════════════════════════
   MAIN COMPONENT
   ═══════════════════════════════════════════ */
export default function App() {
  const svgRef = useRef(null);
  const simRef = useRef(null);
  const [selectedNode, setSelectedNode] = useState(null);
  const [activeFilters, setActiveFilters] = useState(new Set(Object.keys(TYPE_CONFIG)));
  const [searchQuery, setSearchQuery] = useState("");
  const [hoveredNode, setHoveredNode] = useState(null);
  const [stats, setStats] = useState({ nodes: 0, links: 0, actors: 0, threats: 0 });
  const [aiQuery, setAiQuery] = useState("");
  const [aiResponse, setAiResponse] = useState("");
  const [aiLoading, setAiLoading] = useState(false);
  const [activeView, setActiveView] = useState("index");
  const [selectedEvent, setSelectedEvent] = useState(null);
  const [tickerOffset, setTickerOffset] = useState(0);
  const [selectedActor, setSelectedActor] = useState(null);
  const [selectedPhase, setSelectedPhase] = useState(null);
  const [hoveredCountry, setHoveredCountry] = useState(null);
  const [selectedCountry, setSelectedCountry] = useState(null);
  const [selectedDomain, setSelectedDomain] = useState(null);
  const [selectedCrossThreat, setSelectedCrossThreat] = useState(null);
  const [incidentFilter, setIncidentFilter] = useState("all"); // all, critical, high, by_actor
  const [selectedIncident, setSelectedIncident] = useState(null);

  useEffect(() => {
    const id = setInterval(() => setTickerOffset((p) => p + 1), 35);
    return () => clearInterval(id);
  }, []);

  const toggleFilter = (t) => setActiveFilters((p) => { const n = new Set(p); n.has(t) ? n.delete(t) : n.add(t); return n; });

  const getFilteredData = useCallback(() => {
    const fn = THREAT_DATA.nodes.filter((n) => activeFilters.has(n.type) && (!searchQuery || n.label.toLowerCase().includes(searchQuery.toLowerCase()) || n.description.toLowerCase().includes(searchQuery.toLowerCase())));
    const ids = new Set(fn.map((n) => n.id));
    return { nodes: fn, links: THREAT_DATA.links.filter((l) => ids.has(l.source?.id || l.source) && ids.has(l.target?.id || l.target)) };
  }, [activeFilters, searchQuery]);

  const handleAiQuery = async () => {
    if (!aiQuery.trim()) return;
    setAiLoading(true); setAiResponse("");
    try {
      const res = await fetch("http://localhost:3001/api/claude", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ model: "claude-sonnet-4-20250514", max_tokens: 1000,
          system: `You are NEXUS, an elite intelligence analyst AI. Dataset:\n${JSON.stringify(THREAT_DATA, null, 2)}\n\nKill chains:\n${JSON.stringify(ACTOR_KILL_CHAINS, null, 2)}\n\nCyber Incidents (${INCIDENT_STATS.total} documented):\n${JSON.stringify(CYBER_INCIDENTS.slice(0, 40), null, 2)}\n\nIncident Statistics:\n${JSON.stringify(INCIDENT_STATS, null, 2)}\n\nC5ISR domains:\n${JSON.stringify(C5ISR_DOMAINS.map(d => ({id: d.id, label: d.label, status: d.status, threats: d.threats})), null, 2)}\n\nCross-domain threats:\n${JSON.stringify(C5ISR_CROSS_DOMAIN_THREATS, null, 2)}\n\nBe precise, use IC/DoD terminology (C5ISR, JADC2, SIGINT, TTPs, IOC, etc). Reference real incidents when relevant. Under 150 words. Bullet points for key findings.`,
          messages: [{ role: "user", content: aiQuery }] }),
      });
      const data = await res.json();
      setAiResponse(data.content?.map((c) => c.text || "").join("\n") || "No response.");
    } catch { setAiResponse("\u26A0 NEXUS AI offline."); }
    setAiLoading(false);
  };

  // D3 Graph
  useEffect(() => {
    if (activeView !== "graph") return;
    const svg = d3.select(svgRef.current); svg.selectAll("*").remove();
    const w = window.innerWidth || 900, h = window.innerHeight || 600;
    svg.attr("width", w).attr("height", h).attr("viewBox", `0 0 ${w} ${h}`);
    const { nodes, links } = getFilteredData();
    setStats({ nodes: nodes.length, links: links.length, actors: nodes.filter((n) => n.type === "actor").length, threats: nodes.filter((n) => n.severity === "critical").length });
    const defs = svg.append("defs");
    const gl = defs.append("filter").attr("id", "glow"); gl.append("feGaussianBlur").attr("stdDeviation", "3.5").attr("result", "cb");
    const fm = gl.append("feMerge"); fm.append("feMergeNode").attr("in", "cb"); fm.append("feMergeNode").attr("in", "SourceGraphic");
    Object.entries(TYPE_CONFIG).forEach(([t, c]) => { const gr = defs.append("radialGradient").attr("id", `g-${t}`); gr.append("stop").attr("offset", "0%").attr("stop-color", c.color).attr("stop-opacity", 0.8); gr.append("stop").attr("offset", "100%").attr("stop-color", c.color).attr("stop-opacity", 0.1); });
    defs.append("marker").attr("id", "arw").attr("viewBox", "0 -3 6 6").attr("refX", 24).attr("refY", 0).attr("markerWidth", 4).attr("markerHeight", 4).attr("orient", "auto").append("path").attr("d", "M0,-3L6,0L0,3").attr("fill", "#ffffff20");
    const g = svg.append("g"); svg.call(d3.zoom().scaleExtent([0.12, 6]).on("zoom", (e) => g.attr("transform", e.transform)));
    const link = g.append("g").selectAll("line").data(links).join("line").attr("stroke", "#ffffff10").attr("stroke-width", 1).attr("marker-end", "url(#arw)");
    const linkLbl = g.append("g").selectAll("text").data(links).join("text").text((d) => d.relation).attr("fill", "#ffffff00").attr("font-size", "7px").attr("text-anchor", "middle").attr("font-family", "'JetBrains Mono', monospace");
    const node = g.append("g").selectAll("g").data(nodes).join("g").style("cursor", "pointer")
      .call(d3.drag().on("start", (e, d) => { if (!e.active) simRef.current.alphaTarget(0.3).restart(); d.fx = d.x; d.fy = d.y; }).on("drag", (e, d) => { d.fx = e.x; d.fy = e.y; }).on("end", (e, d) => { if (!e.active) simRef.current.alphaTarget(0); d.fx = null; d.fy = null; }));
    node.append("circle").attr("r", (d) => d.severity === "critical" ? 18 : 13).attr("fill", (d) => `url(#g-${d.type})`).attr("opacity", 0.2);
    node.append("circle").attr("r", (d) => d.severity === "critical" ? 15 : 11).attr("fill", (d) => TYPE_CONFIG[d.type].color + "15").attr("stroke", (d) => TYPE_CONFIG[d.type].color).attr("stroke-width", 1.5).attr("filter", "url(#glow)");
    node.append("text").text((d) => TYPE_CONFIG[d.type].icon).attr("text-anchor", "middle").attr("dominant-baseline", "central").attr("font-size", (d) => d.severity === "critical" ? "12px" : "10px");
    node.append("text").text((d) => d.label.length > 20 ? d.label.slice(0, 18) + "\u2026" : d.label).attr("y", (d) => d.severity === "critical" ? 28 : 22).attr("text-anchor", "middle").attr("fill", "#ffffffaa").attr("font-size", "9px").attr("font-family", "'JetBrains Mono', monospace").attr("font-weight", 500);
    node.on("click", (e, d) => { e.stopPropagation(); setSelectedNode(d); });
    node.on("mouseenter", (e, d) => { setHoveredNode(d); link.attr("stroke", (l) => (l.source.id === d.id || l.target.id === d.id) ? TYPE_CONFIG[d.type].color + "60" : "#ffffff05").attr("stroke-width", (l) => (l.source.id === d.id || l.target.id === d.id) ? 2.5 : 0.5); linkLbl.attr("fill", (l) => (l.source.id === d.id || l.target.id === d.id) ? "#ffffffaa" : "#ffffff00"); });
    node.on("mouseleave", () => { setHoveredNode(null); link.attr("stroke", "#ffffff10").attr("stroke-width", 1); linkLbl.attr("fill", "#ffffff00"); });
    svg.on("click", () => setSelectedNode(null));
    const sim = d3.forceSimulation(nodes).force("link", d3.forceLink(links).id((d) => d.id).distance(140)).force("charge", d3.forceManyBody().strength(-420)).force("center", d3.forceCenter(w / 2, h / 2)).force("collision", d3.forceCollide().radius(42))
      .on("tick", () => { link.attr("x1", (d) => d.source.x).attr("y1", (d) => d.source.y).attr("x2", (d) => d.target.x).attr("y2", (d) => d.target.y); linkLbl.attr("x", (d) => (d.source.x + d.target.x) / 2).attr("y", (d) => (d.source.y + d.target.y) / 2); node.attr("transform", (d) => `translate(${d.x},${d.y})`); });
    simRef.current = sim; return () => sim.stop();
  }, [activeFilters, searchQuery, getFilteredData, activeView]);

  const connNodes = selectedNode ? THREAT_DATA.links.filter((l) => (l.source?.id || l.source) === selectedNode.id || (l.target?.id || l.target) === selectedNode.id).map((l) => { const oid = (l.source?.id || l.source) === selectedNode.id ? (l.target?.id || l.target) : (l.source?.id || l.source); return { ...THREAT_DATA.nodes.find((n) => n.id === oid), relation: l.relation }; }) : [];
  const tickerText = ALERT_TICKER.join("     \u25CF     ");

  const threatColorScale = (level) => {
    const colors = ["#10b981", "#3b82f6", "#f59e0b", "#f97316", "#ff3e3e"];
    return colors[Math.min(level - 1, 4)];
  };

  const actors = THREAT_DATA.nodes.filter((n) => n.type === "actor");
  const currentKillChain = selectedActor ? ACTOR_KILL_CHAINS[selectedActor] : null;

  return (
    <div style={{ width: "100%", height: "100vh", background: "#070a10", color: "#e2e8f0", fontFamily: "'JetBrains Mono', 'SF Mono', monospace", position: "relative", overflow: "hidden" }}>
      <div style={{ position: "absolute", inset: 0, background: "repeating-linear-gradient(0deg, transparent, transparent 2px, rgba(255,255,255,0.005) 2px, rgba(255,255,255,0.005) 4px)", pointerEvents: "none", zIndex: 50 }} />
      <div style={{ position: "absolute", inset: 0, backgroundImage: "radial-gradient(circle at 1px 1px, #ffffff05 1px, transparent 0)", backgroundSize: "48px 48px", pointerEvents: "none" }} />

      {/* TICKER */}
      <div style={{ position: "absolute", top: 0, left: 0, right: 0, zIndex: 20, height: 26, background: "#ff3e3e08", borderBottom: "1px solid #ff3e3e15", overflow: "hidden", display: "flex", alignItems: "center" }}>
        <div style={{ position: "absolute", left: 0, top: 0, bottom: 0, width: 100, background: "linear-gradient(90deg, #070a10, transparent)", zIndex: 2 }} />
        <div style={{ position: "absolute", right: 0, top: 0, bottom: 0, width: 100, background: "linear-gradient(270deg, #070a10, transparent)", zIndex: 2 }} />
        <div style={{ position: "absolute", left: 8, zIndex: 3, fontSize: 7, background: "#ff3e3e", color: "#fff", padding: "2px 6px", borderRadius: 2, fontWeight: 700, letterSpacing: "0.1em" }}>LIVE</div>
        <div style={{ whiteSpace: "nowrap", fontSize: 9, color: "#ff3e3ebb", transform: `translateX(-${tickerOffset % (tickerText.length * 5.2)}px)`, paddingLeft: 50 }}>{tickerText}{"     \u25CF     "}{tickerText}</div>
      </div>

      {/* HEADER */}
      <div style={{ position: "absolute", top: 26, left: 0, right: 0, zIndex: 15, padding: "8px 16px", display: "flex", justifyContent: "space-between", alignItems: "center", background: "linear-gradient(180deg, #070a10 65%, transparent)", borderBottom: "1px solid #ffffff06" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <div style={{ width: 8, height: 8, borderRadius: "50%", background: "#ff3e3e", boxShadow: "0 0 10px #ff3e3e80", animation: "pulse 2s infinite" }} />
          <div>
            <div style={{ fontSize: 14, fontWeight: 700, letterSpacing: "0.12em" }}><span style={{ color: "#ff3e3e" }}>N</span><span style={{ color: "#fff" }}>EXUS</span><span style={{ color: "#ffffff30", fontSize: 10, marginLeft: 6 }}>CTI</span></div>
            <div style={{ fontSize: 7, color: "#ffffff28", letterSpacing: "0.3em" }}>CYBER THREAT INTELLIGENCE \u2022 C5ISR PLATFORM</div>
          </div>
        </div>

        <div style={{ display: "flex", gap: 2, background: "#0d1119", borderRadius: 6, padding: 2, border: "1px solid #ffffff08" }}>
          {[{ id: "index", label: "\u2630 INDEX" }, { id: "graph", label: "\u2B21 GRAPH" }, { id: "timeline", label: "\u25F7 TIMELINE" }, { id: "heatmap", label: "\u{1F30D} HEATMAP" }, { id: "killchain", label: "\u2694\uFE0F KILL CHAIN" }, { id: "incidents", label: "\u{1F4A2} INCIDENTS" }, { id: "c5isr", label: "\u{1F3DB}\uFE0F C5ISR" }].map((v) => (
            <button key={v.id} onClick={() => { setActiveView(v.id); setSelectedNode(null); setSelectedEvent(null); }}
              style={{ padding: "4px 10px", borderRadius: 4, border: "none", background: activeView === v.id ? "#ffffff10" : "transparent", color: activeView === v.id ? "#fff" : "#ffffff40", fontSize: 9, fontFamily: "inherit", cursor: "pointer", letterSpacing: "0.08em", transition: "all 0.2s" }}>
              {v.label}
            </button>
          ))}
        </div>

        <div style={{ display: "flex", gap: 16, fontSize: 9 }}>
          {[{ l: "ENTITIES", v: stats.nodes, c: "#3b82f6" }, { l: "LINKS", v: stats.links, c: "#a855f7" }, { l: "ACTORS", v: stats.actors, c: "#ff3e3e" }, { l: "CRITICAL", v: stats.threats, c: "#f59e0b" }].map((x) => (
            <div key={x.l}><span style={{ color: "#ffffff35" }}>{x.l} </span><span style={{ color: x.c }}>{x.v}</span></div>
          ))}
        </div>
      </div>

      {/* LEFT SIDEBAR */}
      <div style={{ position: "absolute", top: 78, left: 10, zIndex: 10, width: 200, display: "flex", flexDirection: "column", gap: 6 }}>
        <input type="text" placeholder="\u2315 Search..." value={searchQuery} onChange={(e) => setSearchQuery(e.target.value)}
          style={{ width: "100%", padding: "5px 8px", background: "#0b0f18", border: "1px solid #ffffff0d", borderRadius: 5, color: "#e2e8f0", fontSize: 10, fontFamily: "inherit", outline: "none", boxSizing: "border-box" }} />
        <div style={{ display: "flex", flexDirection: "column", gap: 2 }}>
          {Object.entries(TYPE_CONFIG).map(([t, c]) => (
            <button key={t} onClick={() => toggleFilter(t)}
              style={{ display: "flex", alignItems: "center", gap: 6, padding: "3px 7px", background: activeFilters.has(t) ? c.color + "12" : "#0b0f18", border: `1px solid ${activeFilters.has(t) ? c.color + "35" : "#ffffff06"}`, borderRadius: 4, color: activeFilters.has(t) ? c.color : "#ffffff25", fontSize: 8, fontFamily: "inherit", cursor: "pointer" }}>
              <span style={{ fontSize: 9 }}>{c.icon}</span><span>{c.label}</span>
              <span style={{ marginLeft: "auto", opacity: 0.5 }}>{THREAT_DATA.nodes.filter((n) => n.type === t).length}</span>
            </button>
          ))}
        </div>
        {/* AI */}
        <div style={{ background: "#0b0f18", border: "1px solid #ffffff0a", borderRadius: 7, padding: 8 }}>
          <div style={{ fontSize: 7, color: "#3b82f6", letterSpacing: "0.2em", marginBottom: 4, display: "flex", alignItems: "center", gap: 4 }}>
            <span style={{ width: 4, height: 4, borderRadius: "50%", background: "#3b82f6", display: "inline-block", boxShadow: "0 0 6px #3b82f6" }} /> NEXUS AI
          </div>
          <textarea value={aiQuery} onChange={(e) => setAiQuery(e.target.value)} onKeyDown={(e) => e.key === "Enter" && !e.shiftKey && (e.preventDefault(), handleAiQuery())}
            placeholder="Ask about threats..." rows={2}
            style={{ width: "100%", padding: "4px 6px", background: "#070a10", border: "1px solid #ffffff0d", borderRadius: 3, color: "#e2e8f0", fontSize: 9, fontFamily: "inherit", outline: "none", resize: "none", boxSizing: "border-box" }} />
          <button onClick={handleAiQuery} disabled={aiLoading}
            style={{ marginTop: 3, width: "100%", padding: "4px", background: aiLoading ? "#ffffff06" : "#3b82f612", border: `1px solid ${aiLoading ? "#ffffff08" : "#3b82f625"}`, borderRadius: 3, color: aiLoading ? "#ffffff40" : "#3b82f6", fontSize: 8, fontFamily: "inherit", cursor: aiLoading ? "wait" : "pointer", letterSpacing: "0.1em" }}>
            {aiLoading ? "\u25CC PROCESSING..." : "QUERY NEXUS \u21B5"}
          </button>
          {aiResponse && <div style={{ marginTop: 5, padding: 6, background: "#070a10", borderRadius: 3, fontSize: 8, color: "#ffffffaa", lineHeight: 1.5, maxHeight: 180, overflowY: "auto", whiteSpace: "pre-wrap", border: "1px solid #ffffff06" }}>{aiResponse}</div>}
        </div>
      </div>

      {/* LEFT SIDEBAR - hidden on index */}
      {activeView !== "index" && (
      <div style={{ position: "absolute", top: 78, left: 10, zIndex: 10, width: 200, display: "flex", flexDirection: "column", gap: 6 }}>
        <input type="text" placeholder="\u2315 Search..." value={searchQuery} onChange={(e) => setSearchQuery(e.target.value)}
          style={{ width: "100%", padding: "5px 8px", background: "#0b0f18", border: "1px solid #ffffff0d", borderRadius: 5, color: "#e2e8f0", fontSize: 10, fontFamily: "inherit", outline: "none", boxSizing: "border-box" }} />
        <div style={{ display: "flex", flexDirection: "column", gap: 2 }}>
          {Object.entries(TYPE_CONFIG).map(([t, c]) => (
            <button key={t} onClick={() => toggleFilter(t)}
              style={{ display: "flex", alignItems: "center", gap: 6, padding: "3px 7px", background: activeFilters.has(t) ? c.color + "12" : "#0b0f18", border: `1px solid ${activeFilters.has(t) ? c.color + "35" : "#ffffff06"}`, borderRadius: 4, color: activeFilters.has(t) ? c.color : "#ffffff25", fontSize: 8, fontFamily: "inherit", cursor: "pointer" }}>
              <span style={{ fontSize: 9 }}>{c.icon}</span><span>{c.label}</span>
              <span style={{ marginLeft: "auto", opacity: 0.5 }}>{THREAT_DATA.nodes.filter((n) => n.type === t).length}</span>
            </button>
          ))}
        </div>
        {/* AI */}
        <div style={{ background: "#0b0f18", border: "1px solid #ffffff0a", borderRadius: 7, padding: 8 }}>
          <div style={{ fontSize: 7, color: "#3b82f6", letterSpacing: "0.2em", marginBottom: 4, display: "flex", alignItems: "center", gap: 4 }}>
            <span style={{ width: 4, height: 4, borderRadius: "50%", background: "#3b82f6", display: "inline-block", boxShadow: "0 0 6px #3b82f6" }} /> NEXUS AI
          </div>
          <textarea value={aiQuery} onChange={(e) => setAiQuery(e.target.value)} onKeyDown={(e) => e.key === "Enter" && !e.shiftKey && (e.preventDefault(), handleAiQuery())}
            placeholder="Ask about threats..." rows={2}
            style={{ width: "100%", padding: "4px 6px", background: "#070a10", border: "1px solid #ffffff0d", borderRadius: 3, color: "#e2e8f0", fontSize: 9, fontFamily: "inherit", outline: "none", resize: "none", boxSizing: "border-box" }} />
          <button onClick={handleAiQuery} disabled={aiLoading}
            style={{ marginTop: 3, width: "100%", padding: "4px", background: aiLoading ? "#ffffff06" : "#3b82f612", border: `1px solid ${aiLoading ? "#ffffff08" : "#3b82f625"}`, borderRadius: 3, color: aiLoading ? "#ffffff40" : "#3b82f6", fontSize: 8, fontFamily: "inherit", cursor: aiLoading ? "wait" : "pointer", letterSpacing: "0.1em" }}>
            {aiLoading ? "\u25CC PROCESSING..." : "QUERY NEXUS \u21B5"}
          </button>
          {aiResponse && <div style={{ marginTop: 5, padding: 6, background: "#070a10", borderRadius: 3, fontSize: 8, color: "#ffffffaa", lineHeight: 1.5, maxHeight: 180, overflowY: "auto", whiteSpace: "pre-wrap", border: "1px solid #ffffff06" }}>{aiResponse}</div>}
        </div>
      </div>
      )}

      {/* ═══ INDEX VIEW ═══ */}
      {activeView === "index" && (
        <div style={{ position: "absolute", top: 78, left: 16, right: 16, bottom: 30, overflowY: "auto", padding: "8px 0" }}>
          {/* Hero */}
          <div style={{ textAlign: "center", padding: "20px 0 24px" }}>
            <div style={{ fontSize: 22, fontWeight: 700, letterSpacing: "0.15em", color: "#fff" }}>
              <span style={{ color: "#ff3e3e" }}>N</span>EXUS <span style={{ color: "#ffffff30" }}>CTI</span>
            </div>
            <div style={{ fontSize: 10, color: "#ffffff40", letterSpacing: "0.2em", marginTop: 4 }}>CYBER THREAT INTELLIGENCE & C5ISR PLATFORM</div>
            <div style={{ fontSize: 11, color: "#ffffff55", maxWidth: 560, margin: "12px auto 0", lineHeight: 1.7 }}>
              A unified operational picture mapping threat actors, malware, vulnerabilities, and infrastructure across all eight C5ISR domains. Powered by AI-driven analysis.
            </div>
          </div>

          {/* Quick Nav Cards */}
          <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 8, marginBottom: 20 }}>
            {[
              { id: "graph", icon: "\u2B21", label: "Entity Graph", desc: "Interactive force-directed network mapping threat actors, malware, vulnerabilities, and infrastructure.", color: "#3b82f6", things: "6 APT groups, 8 malware families, 5 CVEs, 6 sectors, 4 C2 IPs, 8 crypto threats" },
              { id: "timeline", icon: "\u25F7", label: "Attack Timeline", desc: "15 landmark cyber operations from Stuxnet (2010) to Bybit heist (2025).", color: "#f59e0b", things: "Stuxnet, WannaCry, NotPetya, SolarWinds, Log4Shell, MOVEit, Volt Typhoon, crypto heists" },
              { id: "heatmap", icon: "\u{1F30D}", label: "Threat Heatmap", desc: "Global map of 10 nation-state threat origins with animated attack corridors.", color: "#10b981", things: "Russia, China, North Korea, Iran, US, Ukraine, Israel, Vietnam, India, Turkey" },
              { id: "killchain", icon: "\u2694\uFE0F", label: "Kill Chain Analysis", desc: "Full MITRE ATT&CK breakdown for each actor across 7 kill chain phases.", color: "#a855f7", things: "APT28, APT29, Lazarus, APT41, Sandworm, Kimsuky — 49 TTPs mapped" },
              { id: "incidents", icon: "\u{1F4A2}", label: "Cyber Incidents", desc: `${INCIDENT_STATS.total} documented operations with full attribution and operational detail.`, color: "#f97316", things: `${INCIDENT_STATS.unique_actors} actors, ${INCIDENT_STATS.unique_countries} countries, ${INCIDENT_STATS.by_severity?.critical || 0} critical incidents` },
              { id: "c5isr", icon: "\u{1F3DB}\uFE0F", label: "C5ISR Status", desc: "Operational status of all 8 C5ISR domains with 30 assets and 5 cross-domain threats.", color: "#ec4899", things: "Command, Control, Comms, Computers, Cyber, Intel, Surveillance, Recon" },
            ].map((card) => (
              <button key={card.id} onClick={() => setActiveView(card.id)}
                style={{ padding: "14px 12px", background: "#0b0f18", border: `1px solid ${card.color}20`, borderRadius: 8, cursor: "pointer", textAlign: "left", fontFamily: "inherit", transition: "all 0.2s", display: "flex", flexDirection: "column", gap: 6 }}
                onMouseEnter={(e) => { e.currentTarget.style.borderColor = card.color + "50"; e.currentTarget.style.background = card.color + "08"; }}
                onMouseLeave={(e) => { e.currentTarget.style.borderColor = card.color + "20"; e.currentTarget.style.background = "#0b0f18"; }}>
                <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                  <span style={{ fontSize: 16 }}>{card.icon}</span>
                  <span style={{ fontSize: 11, fontWeight: 700, color: card.color }}>{card.label}</span>
                </div>
                <div style={{ fontSize: 9, color: "#ffffff55", lineHeight: 1.4 }}>{card.desc}</div>
                <div style={{ fontSize: 8, color: "#ffffff30", lineHeight: 1.3, borderTop: "1px solid #ffffff08", paddingTop: 5, marginTop: 2 }}>{card.things}</div>
              </button>
            ))}
          </div>

          {/* What to search / explore */}
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 12 }}>
            {/* Threat Actors index */}
            <div style={{ background: "#0b0f18", border: "1px solid #ff3e3e15", borderRadius: 8, padding: 12 }}>
              <div style={{ fontSize: 8, color: "#ff3e3e", letterSpacing: "0.15em", marginBottom: 8, display: "flex", alignItems: "center", gap: 5 }}>
                <span style={{ fontSize: 10 }}>{"\u{1F464}"}</span> THREAT ACTORS ({THREAT_DATA.nodes.filter(n => n.type === "actor").length})
              </div>
              {THREAT_DATA.nodes.filter(n => n.type === "actor").map((a) => (
                <div key={a.id} onClick={() => { setActiveView("graph"); setTimeout(() => setSelectedNode(a), 100); }}
                  style={{ padding: "6px 8px", marginBottom: 3, background: "#070a10", border: "1px solid #ffffff05", borderRadius: 4, cursor: "pointer", transition: "all 0.15s" }}
                  onMouseEnter={(e) => e.currentTarget.style.borderColor = "#ff3e3e30"}
                  onMouseLeave={(e) => e.currentTarget.style.borderColor = "#ffffff05"}>
                  <div style={{ fontSize: 10, color: "#ff3e3ecc", fontWeight: 600 }}>{a.label}</div>
                  <div style={{ fontSize: 8, color: "#ffffff35", marginTop: 1 }}>{a.country} \u2022 {a.severity.toUpperCase()}</div>
                </div>
              ))}
            </div>

            {/* Malware & Vulnerabilities index */}
            <div style={{ background: "#0b0f18", border: "1px solid #a855f715", borderRadius: 8, padding: 12 }}>
              <div style={{ fontSize: 8, color: "#a855f7", letterSpacing: "0.15em", marginBottom: 8, display: "flex", alignItems: "center", gap: 5 }}>
                <span style={{ fontSize: 10 }}>{"\u{1F9A0}"}</span> MALWARE ({THREAT_DATA.nodes.filter(n => n.type === "malware").length})
              </div>
              {THREAT_DATA.nodes.filter(n => n.type === "malware").map((m) => (
                <div key={m.id} onClick={() => { setActiveView("graph"); setTimeout(() => setSelectedNode(m), 100); }}
                  style={{ padding: "5px 8px", marginBottom: 2, background: "#070a10", border: "1px solid #ffffff05", borderRadius: 4, cursor: "pointer", transition: "all 0.15s" }}
                  onMouseEnter={(e) => e.currentTarget.style.borderColor = "#a855f730"}
                  onMouseLeave={(e) => e.currentTarget.style.borderColor = "#ffffff05"}>
                  <div style={{ fontSize: 9, color: "#a855f7cc", fontWeight: 600 }}>{m.label}</div>
                  <div style={{ fontSize: 7, color: "#ffffff30", marginTop: 1 }}>{m.description.slice(0, 60)}...</div>
                </div>
              ))}
              <div style={{ fontSize: 8, color: "#f59e0b", letterSpacing: "0.15em", marginTop: 10, marginBottom: 8, display: "flex", alignItems: "center", gap: 5 }}>
                <span style={{ fontSize: 10 }}>{"\u26A1"}</span> VULNERABILITIES ({THREAT_DATA.nodes.filter(n => n.type === "vulnerability").length})
              </div>
              {THREAT_DATA.nodes.filter(n => n.type === "vulnerability").map((v) => (
                <div key={v.id} onClick={() => { setActiveView("graph"); setTimeout(() => setSelectedNode(v), 100); }}
                  style={{ padding: "5px 8px", marginBottom: 2, background: "#070a10", border: "1px solid #ffffff05", borderRadius: 4, cursor: "pointer", transition: "all 0.15s" }}
                  onMouseEnter={(e) => e.currentTarget.style.borderColor = "#f59e0b30"}
                  onMouseLeave={(e) => e.currentTarget.style.borderColor = "#ffffff05"}>
                  <div style={{ fontSize: 9, color: "#f59e0bcc", fontWeight: 600 }}>{v.label}</div>
                  <div style={{ fontSize: 7, color: "#ffffff30", marginTop: 1 }}>{v.description.slice(0, 60)}...</div>
                </div>
              ))}
            </div>

            {/* Suggested queries & key stats */}
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              {/* Try asking the AI */}
              <div style={{ background: "#0b0f18", border: "1px solid #3b82f615", borderRadius: 8, padding: 12 }}>
                <div style={{ fontSize: 8, color: "#3b82f6", letterSpacing: "0.15em", marginBottom: 8, display: "flex", alignItems: "center", gap: 5 }}>
                  <span style={{ width: 5, height: 5, borderRadius: "50%", background: "#3b82f6", display: "inline-block", boxShadow: "0 0 6px #3b82f6" }} /> TRY ASKING THE AI ANALYST
                </div>
                {[
                  "Which actors share TTPs with APT28?",
                  "What sectors are most at risk?",
                  "Trace the SolarWinds kill chain",
                  "Which C5ISR domains are most vulnerable?",
                  "Compare Lazarus and Sandworm operations",
                  "What exploits enable the most actors?",
                  "Predict next likely APT29 target",
                  "How do Russian actors differ from Chinese?",
                ].map((q, i) => (
                  <div key={i} onClick={() => { setActiveView("graph"); setAiQuery(q); }}
                    style={{ padding: "5px 8px", marginBottom: 2, background: "#070a10", border: "1px solid #ffffff05", borderRadius: 4, cursor: "pointer", fontSize: 9, color: "#3b82f6aa", transition: "all 0.15s" }}
                    onMouseEnter={(e) => { e.currentTarget.style.borderColor = "#3b82f630"; e.currentTarget.style.color = "#3b82f6"; }}
                    onMouseLeave={(e) => { e.currentTarget.style.borderColor = "#ffffff05"; e.currentTarget.style.color = "#3b82f6aa"; }}>
                    {"\u2192"} {q}
                  </div>
                ))}
              </div>

              {/* Platform stats */}
              <div style={{ background: "#0b0f18", border: "1px solid #ffffff08", borderRadius: 8, padding: 12 }}>
                <div style={{ fontSize: 8, color: "#ffffff40", letterSpacing: "0.15em", marginBottom: 8 }}>PLATFORM INTELLIGENCE</div>
                {[
                  { label: "Threat actors tracked", value: "6", color: "#ff3e3e" },
                  { label: "Malware families", value: "8", color: "#a855f7" },
                  { label: "CVEs mapped", value: "5", color: "#f59e0b" },
                  { label: "Target sectors", value: "6", color: "#3b82f6" },
                  { label: "C2 infrastructure nodes", value: "4", color: "#10b981" },
                  { label: "Entity relationships", value: "42", color: "#ec4899" },
                  { label: "Timeline events", value: "13", color: "#f59e0b" },
                  { label: "C5ISR domains", value: "8", color: "#3b82f6" },
                  { label: "MITRE ATT&CK TTPs", value: "49+", color: "#a855f7" },
                  { label: "Cross-domain threats", value: "5", color: "#ff3e3e" },
                ].map((s, i) => (
                  <div key={i} style={{ display: "flex", justifyContent: "space-between", padding: "3px 0", borderBottom: "1px solid #ffffff05" }}>
                    <span style={{ fontSize: 9, color: "#ffffff45" }}>{s.label}</span>
                    <span style={{ fontSize: 9, color: s.color, fontWeight: 700 }}>{s.value}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* C5ISR mapping footer */}
          <div style={{ marginTop: 16, background: "#0b0f18", border: "1px solid #ffffff08", borderRadius: 8, padding: "12px 16px" }}>
            <div style={{ fontSize: 8, color: "#ffffff40", letterSpacing: "0.15em", marginBottom: 8 }}>C5ISR DOMAIN MAPPING</div>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 6, fontSize: 9 }}>
              {[
                { view: "\u2B21 Graph", domains: "C5 Cyber, I Intelligence", color: "#3b82f6" },
                { view: "\u{1F30D} Heatmap", domains: "I Intelligence, S Surveillance, R Recon", color: "#10b981" },
                { view: "\u2694\uFE0F Kill Chain", domains: "C5 Cyber (deep ATT&CK dive)", color: "#a855f7" },
                { view: "\u25F7 Timeline", domains: "C3 Comms, C4 Computers, C5 Cyber", color: "#f59e0b" },
              ].map((m, i) => (
                <div key={i} style={{ padding: "8px 10px", background: "#070a10", border: `1px solid ${m.color}15`, borderRadius: 5 }}>
                  <div style={{ color: m.color, fontWeight: 700, marginBottom: 3 }}>{m.view}</div>
                  <div style={{ color: "#ffffff40", fontSize: 8, lineHeight: 1.4 }}>{m.domains}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* ═══ GRAPH VIEW ═══ */}
      {activeView === "graph" && (
        <>
          <div style={{ position: "absolute", inset: 0 }}><svg ref={svgRef} style={{ width: "100%", height: "100%" }} /></div>
          {hoveredNode && !selectedNode && (
            <div style={{ position: "absolute", bottom: 44, left: "50%", transform: "translateX(-50%)", zIndex: 10, background: "#0b0f18ee", border: `1px solid ${TYPE_CONFIG[hoveredNode.type].color}25`, borderRadius: 7, padding: "7px 14px", fontSize: 10, display: "flex", gap: 10, alignItems: "center", maxWidth: 500 }}>
              <span style={{ fontSize: 15 }}>{TYPE_CONFIG[hoveredNode.type].icon}</span>
              <div><div style={{ fontWeight: 600, color: TYPE_CONFIG[hoveredNode.type].color }}>{hoveredNode.label}</div><div style={{ color: "#ffffff55", fontSize: 9 }}>{hoveredNode.description}</div></div>
              <div style={{ padding: "2px 7px", borderRadius: 3, background: SEVERITY_COLORS[hoveredNode.severity] + "15", color: SEVERITY_COLORS[hoveredNode.severity], fontSize: 7, fontWeight: 700, textTransform: "uppercase", whiteSpace: "nowrap" }}>{hoveredNode.severity}</div>
            </div>
          )}
          {selectedNode && (
            <div style={{ position: "absolute", top: 78, right: 10, zIndex: 10, width: 250, background: "#0b0f18f2", border: `1px solid ${TYPE_CONFIG[selectedNode.type].color}20`, borderRadius: 9, padding: 14 }}>
              <div style={{ display: "flex", justifyContent: "space-between" }}><span style={{ fontSize: 20 }}>{TYPE_CONFIG[selectedNode.type].icon}</span><button onClick={() => setSelectedNode(null)} style={{ background: "none", border: "none", color: "#ffffff25", cursor: "pointer", fontSize: 14, fontFamily: "inherit" }}>{"\u2715"}</button></div>
              <div style={{ marginTop: 4, fontWeight: 700, fontSize: 12, color: TYPE_CONFIG[selectedNode.type].color }}>{selectedNode.label}</div>
              <div style={{ display: "flex", gap: 4, marginTop: 4, flexWrap: "wrap" }}>
                <span style={{ padding: "1px 6px", borderRadius: 3, background: TYPE_CONFIG[selectedNode.type].color + "15", color: TYPE_CONFIG[selectedNode.type].color, fontSize: 7, textTransform: "uppercase" }}>{selectedNode.type}</span>
                <span style={{ padding: "1px 6px", borderRadius: 3, background: SEVERITY_COLORS[selectedNode.severity] + "15", color: SEVERITY_COLORS[selectedNode.severity], fontSize: 7, textTransform: "uppercase" }}>{selectedNode.severity}</span>
                {selectedNode.country && <span style={{ padding: "1px 6px", borderRadius: 3, background: "#ffffff08", color: "#ffffff50", fontSize: 7 }}>{selectedNode.country}</span>}
              </div>
              <div style={{ marginTop: 8, fontSize: 10, color: "#ffffff65", lineHeight: 1.5 }}>{selectedNode.description}</div>
              {connNodes.length > 0 && <div style={{ marginTop: 10 }}><div style={{ fontSize: 7, color: "#ffffff30", letterSpacing: "0.15em", marginBottom: 4 }}>CONNECTIONS ({connNodes.length})</div>
                <div style={{ display: "flex", flexDirection: "column", gap: 2, maxHeight: 160, overflowY: "auto" }}>
                  {connNodes.map((cn, i) => (<button key={i} onClick={() => setSelectedNode(THREAT_DATA.nodes.find((n) => n.id === cn.id))} style={{ display: "flex", alignItems: "center", gap: 6, padding: "3px 5px", background: "#070a10", border: "1px solid #ffffff05", borderRadius: 4, cursor: "pointer", textAlign: "left", fontFamily: "inherit" }}><span style={{ fontSize: 9 }}>{TYPE_CONFIG[cn.type]?.icon}</span><div style={{ flex: 1, minWidth: 0 }}><div style={{ fontSize: 8, color: TYPE_CONFIG[cn.type]?.color, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>{cn.label}</div><div style={{ fontSize: 6, color: "#ffffff25", textTransform: "uppercase" }}>{cn.relation}</div></div></button>))}
                </div></div>}
            </div>
          )}
        </>
      )}

      {/* ═══ TIMELINE VIEW ═══ */}
      {activeView === "timeline" && (
        <div style={{ position: "absolute", top: 78, left: 224, right: 10, bottom: 30, overflowY: "auto", padding: "12px 0 12px 20px" }}>
          <div style={{ position: "relative", paddingLeft: 70 }}>
            <div style={{ position: "absolute", left: 55, top: 0, bottom: 0, width: 2, background: "linear-gradient(180deg, #ff3e3e30, #3b82f630, #a855f730)", borderRadius: 1 }} />
            {TIMELINE_EVENTS.map((evt, i) => { const sel = selectedEvent === i; const ec = EVENT_COLORS[evt.type] || "#fff"; return (
              <div key={i} onClick={() => setSelectedEvent(sel ? null : i)} style={{ position: "relative", marginBottom: 14, cursor: "pointer" }}>
                <div style={{ position: "absolute", left: -70, top: 3, width: 52, textAlign: "right", fontSize: 8, color: "#ffffff35" }}>{evt.date}</div>
                <div style={{ position: "absolute", left: -12, top: 4, width: 10, height: 10, borderRadius: "50%", background: sel ? ec : ec + "30", border: `2px solid ${ec}`, boxShadow: sel ? `0 0 14px ${ec}50` : "none", transition: "all 0.25s" }} />
                <div style={{ marginLeft: 14, padding: "8px 12px", background: sel ? ec + "0c" : "#0b0f18", border: `1px solid ${sel ? ec + "30" : "#ffffff06"}`, borderRadius: 7, transition: "all 0.2s" }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 6 }}>
                    <div style={{ fontSize: 11, fontWeight: 600, color: sel ? ec : "#ffffffbb" }}>{evt.title}</div>
                    <div style={{ display: "flex", gap: 3, flexShrink: 0 }}>
                      <span style={{ padding: "1px 6px", borderRadius: 3, background: ec + "15", color: ec, fontSize: 7, textTransform: "uppercase" }}>{evt.type}</span>
                      <span style={{ padding: "1px 6px", borderRadius: 3, background: SEVERITY_COLORS[evt.severity] + "15", color: SEVERITY_COLORS[evt.severity], fontSize: 7, textTransform: "uppercase" }}>{evt.severity}</span>
                    </div>
                  </div>
                  <div style={{ fontSize: 8, color: "#ffffff40", marginTop: 2 }}>ATTR: {evt.actor}</div>
                  {sel && <div style={{ marginTop: 8, fontSize: 10, color: "#ffffff75", lineHeight: 1.6, borderTop: "1px solid #ffffff08", paddingTop: 8 }}>{evt.description}</div>}
                </div>
              </div>); })}
          </div>
        </div>
      )}

      {/* ═══ HEATMAP VIEW ═══ */}
      {activeView === "heatmap" && (
        <div style={{ position: "absolute", top: 78, left: 224, right: 10, bottom: 30, display: "flex", flexDirection: "column" }}>
          <div style={{ fontSize: 8, color: "#ffffff35", letterSpacing: "0.15em", padding: "8px 0", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <span>GLOBAL THREAT ORIGIN HEATMAP</span>
            <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
              <span style={{ fontSize: 7, color: "#ffffff30" }}>THREAT LEVEL:</span>
              {[1, 2, 3, 4, 5].map((l) => (<div key={l} style={{ display: "flex", alignItems: "center", gap: 3 }}><div style={{ width: 8, height: 8, borderRadius: "50%", background: threatColorScale(l), opacity: 0.7 }} /><span style={{ fontSize: 7, color: "#ffffff40" }}>{l}</span></div>))}
            </div>
          </div>
          <div style={{ flex: 1, position: "relative", background: "#0b0f18", borderRadius: 8, border: "1px solid #ffffff08", overflow: "hidden" }}>
            {/* Map background with grid */}
            <div style={{ position: "absolute", inset: 0, background: "radial-gradient(ellipse at 50% 50%, #0f1a2e 0%, #070a10 70%)" }} />
            <div style={{ position: "absolute", inset: 0, backgroundImage: "radial-gradient(circle at 1px 1px, #ffffff08 0.5px, transparent 0)", backgroundSize: "30px 30px" }} />

            {/* Simple continent outlines as SVG */}
            <svg viewBox="0 0 800 450" style={{ position: "absolute", inset: 0, width: "100%", height: "100%" }}>
              <defs>
                <filter id="mapGlow"><feGaussianBlur stdDeviation="2" result="cb" /><feMerge><feMergeNode in="cb" /><feMergeNode in="SourceGraphic" /></feMerge></filter>
                {COUNTRY_THREAT_DATA.map((c) => (
                  <radialGradient key={`rg-${c.id}`} id={`rg-${c.id}`}>
                    <stop offset="0%" stopColor={threatColorScale(c.threat_level)} stopOpacity="0.6" />
                    <stop offset="100%" stopColor={threatColorScale(c.threat_level)} stopOpacity="0" />
                  </radialGradient>
                ))}
              </defs>

              {/* Simple landmass outlines */}
              <g opacity="0.15" fill="none" stroke="#3b82f6" strokeWidth="0.8">
                {/* North America */}
                <path d="M50,80 L120,60 L180,70 L200,100 L190,140 L170,170 L140,200 L120,210 L100,200 L80,160 L60,130 L50,100Z" />
                {/* South America */}
                <path d="M140,220 L170,210 L190,230 L200,270 L190,310 L175,350 L155,380 L140,370 L130,330 L125,290 L130,250Z" />
                {/* Europe */}
                <path d="M350,60 L390,55 L420,65 L440,80 L430,100 L410,110 L380,115 L360,105 L345,90Z" />
                {/* Africa */}
                <path d="M360,130 L400,120 L430,140 L440,180 L435,230 L420,280 L400,310 L380,300 L360,270 L355,220 L350,170Z" />
                {/* Asia */}
                <path d="M440,50 L520,40 L600,50 L660,70 L680,100 L670,130 L640,150 L600,160 L550,155 L500,140 L460,120 L440,90Z" />
                {/* Australia */}
                <path d="M620,280 L670,275 L700,290 L710,320 L690,340 L650,345 L620,330 L610,310Z" />
              </g>

              {/* Threat markers */}
              {COUNTRY_THREAT_DATA.map((c) => {
                const [x, y] = mapProject(c.lat, c.lng, 800, 450);
                const r = 12 + c.threat_level * 6;
                const isHovered = hoveredCountry === c.id;
                const isSelected = selectedCountry === c.id;
                return (
                  <g key={c.id} onMouseEnter={() => setHoveredCountry(c.id)} onMouseLeave={() => setHoveredCountry(null)} onClick={() => setSelectedCountry(isSelected ? null : c.id)} style={{ cursor: "pointer" }}>
                    {/* Glow ring */}
                    <circle cx={x} cy={y} r={r} fill={`url(#rg-${c.id})`} opacity={isHovered || isSelected ? 1 : 0.6}>
                      <animate attributeName="r" from={r - 3} to={r + 5} dur="3s" repeatCount="indefinite" />
                      <animate attributeName="opacity" from={isHovered ? 1 : 0.6} to={isHovered ? 0.7 : 0.2} dur="3s" repeatCount="indefinite" />
                    </circle>
                    {/* Core dot */}
                    <circle cx={x} cy={y} r={4 + c.threat_level} fill={threatColorScale(c.threat_level)} opacity={isHovered || isSelected ? 1 : 0.8} filter="url(#mapGlow)" stroke={isSelected ? "#fff" : "none"} strokeWidth={isSelected ? 1.5 : 0} />
                    {/* Label */}
                    <text x={x} y={y - 14 - c.threat_level * 2} textAnchor="middle" fill={isHovered || isSelected ? "#ffffffcc" : "#ffffff50"} fontSize="8" fontFamily="'JetBrains Mono', monospace" fontWeight="600">{c.name}</text>
                    {/* Attack count */}
                    <text x={x} y={y + 18 + c.threat_level * 2} textAnchor="middle" fill={threatColorScale(c.threat_level)} fontSize="7" fontFamily="'JetBrains Mono', monospace" opacity={isHovered || isSelected ? 1 : 0.5}>{c.attacks} ops</text>
                  </g>
                );
              })}

              {/* Attack flow lines between countries */}
              {[
                { from: "russia", to: "ukraine", opacity: 0.4 },
                { from: "russia", to: "usa", opacity: 0.3 },
                { from: "china", to: "usa", opacity: 0.35 },
                { from: "nkorea", to: "usa", opacity: 0.2 },
                { from: "iran", to: "israel", opacity: 0.25 },
              ].map((flow, i) => {
                const src = COUNTRY_THREAT_DATA.find((c) => c.id === flow.from);
                const tgt = COUNTRY_THREAT_DATA.find((c) => c.id === flow.to);
                if (!src || !tgt) return null;
                const [x1, y1] = mapProject(src.lat, src.lng, 800, 450);
                const [x2, y2] = mapProject(tgt.lat, tgt.lng, 800, 450);
                const mx = (x1 + x2) / 2, my = Math.min(y1, y2) - 30;
                return <path key={i} d={`M${x1},${y1} Q${mx},${my} ${x2},${y2}`} fill="none" stroke="#ff3e3e" strokeWidth="0.8" opacity={flow.opacity} strokeDasharray="4,4"><animate attributeName="stroke-dashoffset" from="0" to="-8" dur="1s" repeatCount="indefinite" /></path>;
              })}
            </svg>

            {/* Country detail panel */}
            {selectedCountry && (() => {
              const c = COUNTRY_THREAT_DATA.find((x) => x.id === selectedCountry);
              if (!c) return null;
              return (
                <div style={{ position: "absolute", top: 12, right: 12, width: 260, background: "#0b0f18f5", border: `1px solid ${threatColorScale(c.threat_level)}25`, borderRadius: 8, padding: 14 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <div style={{ fontSize: 13, fontWeight: 700, color: threatColorScale(c.threat_level) }}>{c.name}</div>
                    <button onClick={() => setSelectedCountry(null)} style={{ background: "none", border: "none", color: "#ffffff25", cursor: "pointer", fontFamily: "inherit" }}>{"\u2715"}</button>
                  </div>
                  <div style={{ display: "flex", gap: 6, marginTop: 6 }}>
                    <div style={{ padding: "3px 8px", borderRadius: 4, background: threatColorScale(c.threat_level) + "18", color: threatColorScale(c.threat_level), fontSize: 8 }}>THREAT LVL {c.threat_level}/5</div>
                    <div style={{ padding: "3px 8px", borderRadius: 4, background: "#ffffff08", color: "#ffffff60", fontSize: 8 }}>{c.attacks} OPERATIONS</div>
                  </div>
                  <div style={{ marginTop: 10, fontSize: 9, color: "#ffffff70", lineHeight: 1.5 }}>{c.description}</div>
                  {c.actors.length > 0 && <div style={{ marginTop: 10 }}>
                    <div style={{ fontSize: 7, color: "#ffffff30", letterSpacing: "0.15em", marginBottom: 4 }}>KNOWN THREAT ACTORS</div>
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 3 }}>
                      {c.actors.map((a) => <span key={a} style={{ padding: "2px 7px", borderRadius: 3, background: "#ff3e3e15", color: "#ff3e3ecc", fontSize: 8 }}>{a}</span>)}
                    </div>
                  </div>}
                </div>
              );
            })()}
          </div>
        </div>
      )}

      {/* ═══ KILL CHAIN VIEW ═══ */}
      {activeView === "killchain" && (
        <div style={{ position: "absolute", top: 78, left: 224, right: 10, bottom: 30, display: "flex", flexDirection: "column", gap: 10, overflowY: "auto", padding: "8px 0" }}>
          <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
            <span style={{ fontSize: 8, color: "#ffffff35", letterSpacing: "0.15em" }}>SELECT THREAT ACTOR:</span>
            <div style={{ display: "flex", gap: 4 }}>
              {actors.map((a) => (
                <button key={a.id} onClick={() => { setSelectedActor(a.id); setSelectedPhase(null); }}
                  style={{ padding: "4px 10px", borderRadius: 4, background: selectedActor === a.id ? "#ff3e3e20" : "#0b0f18", border: `1px solid ${selectedActor === a.id ? "#ff3e3e40" : "#ffffff08"}`, color: selectedActor === a.id ? "#ff3e3e" : "#ffffff50", fontSize: 9, fontFamily: "inherit", cursor: "pointer", transition: "all 0.2s" }}>
                  {a.label.split(" (")[0]}
                </button>
              ))}
            </div>
          </div>

          {currentKillChain ? (
            <>
              {/* Kill chain pipeline */}
              <div style={{ display: "flex", gap: 4, padding: "12px 0" }}>
                {KILL_CHAIN_PHASES.map((phase, i) => {
                  const data = currentKillChain[phase.id];
                  const isSelected = selectedPhase === phase.id;
                  return (
                    <div key={phase.id} onClick={() => setSelectedPhase(isSelected ? null : phase.id)}
                      style={{ flex: 1, cursor: "pointer", position: "relative" }}>
                      {/* Arrow connector */}
                      {i > 0 && <div style={{ position: "absolute", left: -6, top: "50%", transform: "translateY(-50%)", width: 0, height: 0, borderTop: "6px solid transparent", borderBottom: "6px solid transparent", borderLeft: `6px solid ${KILL_CHAIN_PHASES[i - 1].color}30` }} />}
                      <div style={{ padding: "10px 8px", background: isSelected ? phase.color + "18" : "#0b0f18", border: `1px solid ${isSelected ? phase.color + "50" : "#ffffff08"}`, borderRadius: 6, textAlign: "center", transition: "all 0.2s", minHeight: 70, display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", gap: 4 }}>
                        <div style={{ fontSize: 18 }}>{phase.icon}</div>
                        <div style={{ fontSize: 7, fontWeight: 700, color: isSelected ? phase.color : "#ffffff60", letterSpacing: "0.1em" }}>{phase.short}</div>
                        <div style={{ fontSize: 7, color: "#ffffff30" }}>{data?.ttps?.length || 0} TTPs</div>
                      </div>
                      {/* Progress bar */}
                      <div style={{ marginTop: 4, height: 3, borderRadius: 2, background: phase.color + "15" }}>
                        <div style={{ height: "100%", borderRadius: 2, background: `linear-gradient(90deg, ${phase.color}80, ${phase.color}40)`, width: "100%", opacity: isSelected ? 1 : 0.4, transition: "opacity 0.3s" }} />
                      </div>
                    </div>
                  );
                })}
              </div>

              {/* Phase detail */}
              {selectedPhase && currentKillChain[selectedPhase] && (() => {
                const phase = KILL_CHAIN_PHASES.find((p) => p.id === selectedPhase);
                const data = currentKillChain[selectedPhase];
                return (
                  <div style={{ background: "#0b0f18", border: `1px solid ${phase.color}25`, borderRadius: 8, padding: 16 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 10 }}>
                      <span style={{ fontSize: 20 }}>{phase.icon}</span>
                      <div>
                        <div style={{ fontSize: 13, fontWeight: 700, color: phase.color }}>{phase.label}</div>
                        <div style={{ fontSize: 8, color: "#ffffff40" }}>{phase.desc}</div>
                      </div>
                    </div>

                    <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
                      <div>
                        <div style={{ fontSize: 7, color: "#ffffff30", letterSpacing: "0.15em", marginBottom: 6 }}>MITRE ATT&CK TECHNIQUES</div>
                        <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                          {data.ttps.map((ttp, i) => (
                            <div key={i} style={{ padding: "5px 8px", background: phase.color + "0a", border: `1px solid ${phase.color}15`, borderRadius: 4, fontSize: 9, color: "#ffffffbb" }}>{ttp}</div>
                          ))}
                        </div>
                      </div>
                      <div>
                        <div style={{ fontSize: 7, color: "#ffffff30", letterSpacing: "0.15em", marginBottom: 6 }}>TOOLS & MALWARE</div>
                        <div style={{ display: "flex", flexWrap: "wrap", gap: 4, marginBottom: 12 }}>
                          {data.tools.map((tool, i) => (
                            <span key={i} style={{ padding: "3px 8px", borderRadius: 3, background: "#a855f715", color: "#a855f7cc", fontSize: 8 }}>{tool}</span>
                          ))}
                        </div>
                        <div style={{ fontSize: 7, color: "#ffffff30", letterSpacing: "0.15em", marginBottom: 6 }}>ANALYST ASSESSMENT</div>
                        <div style={{ fontSize: 10, color: "#ffffff70", lineHeight: 1.6 }}>{data.desc}</div>
                      </div>
                    </div>
                  </div>
                );
              })()}

              {!selectedPhase && (
                <div style={{ textAlign: "center", padding: 20, color: "#ffffff25", fontSize: 10 }}>
                  Select a kill chain phase above to view MITRE ATT&CK details, tools, and analyst assessment
                </div>
              )}
            </>
          ) : (
            <div style={{ textAlign: "center", padding: 40, color: "#ffffff25", fontSize: 11 }}>
              Select a threat actor above to analyze their full kill chain
            </div>
          )}
        </div>
      )}

      {/* ═══ INCIDENTS VIEW ═══ */}
      {activeView === "incidents" && (
        <div style={{ position: "absolute", top: 78, left: 224, right: 10, bottom: 30, display: "flex", flexDirection: "column", gap: 8, overflowY: "auto", padding: "8px 0" }}>
          {/* Header */}
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 4 }}>
            <div>
              <div style={{ fontSize: 8, color: "#f59e0b", letterSpacing: "0.15em", marginBottom: 2 }}>CYBER OPERATIONS DATABASE</div>
              <div style={{ fontSize: 10, color: "#ffffffaa", fontWeight: 600 }}>{INCIDENT_STATS.total} Documented Incidents</div>
            </div>
            <div style={{ display: "flex", gap: 2 }}>
              {[
                { label: "ALL", value: "all", count: INCIDENT_STATS.total },
                { label: "CRITICAL", value: "critical", count: INCIDENT_STATS.by_severity?.critical || 0 },
                { label: "HIGH", value: "high", count: INCIDENT_STATS.by_severity?.high || 0 },
              ].map(f => (
                <button key={f.value} onClick={() => setIncidentFilter(f.value)}
                  style={{ padding: "3px 8px", background: incidentFilter === f.value ? "#f59e0b15" : "#ffffff05", border: `1px solid ${incidentFilter === f.value ? "#f59e0b40" : "#ffffff08"}`, borderRadius: 3, color: incidentFilter === f.value ? "#f59e0b" : "#ffffff60", fontSize: 8, cursor: "pointer", fontFamily: "inherit", letterSpacing: "0.08em" }}>
                  {f.label} ({f.count})
                </button>
              ))}
            </div>
          </div>

          {/* Statistics Grid */}
          <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 4 }}>
            {[
              { label: "Total Incidents", value: INCIDENT_STATS.total, color: "#3b82f6" },
              { label: "Threat Actors", value: INCIDENT_STATS.unique_actors, color: "#ff3e3e" },
              { label: "Countries/Regions", value: INCIDENT_STATS.unique_countries, color: "#10b981" },
              { label: "Critical", value: INCIDENT_STATS.by_severity?.critical || 0, color: "#f59e0b" },
            ].map((stat, idx) => (
              <div key={idx} style={{ background: "#0b0f18", border: `1px solid ${stat.color}15`, borderRadius: 5, padding: "8px 10px", textAlign: "center" }}>
                <div style={{ fontSize: 14, fontWeight: 700, color: stat.color }}>{stat.value}</div>
                <div style={{ fontSize: 7, color: "#ffffff35", marginTop: 2 }}>{stat.label}</div>
              </div>
            ))}
          </div>

          {/* Incidents by Type */}
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 6 }}>
            {/* Incidents List */}
            <div>
              <div style={{ fontSize: 8, color: "#ffffff35", letterSpacing: "0.15em", marginBottom: 4 }}>INCIDENT TIMELINE</div>
              <div style={{ display: "flex", flexDirection: "column", gap: 2, maxHeight: 450, overflowY: "auto" }}>
                {CYBER_INCIDENTS.filter(inc => incidentFilter === "all" || inc.severity === incidentFilter).sort((a, b) => new Date(b.date) - new Date(a.date)).map((incident) => {
                  const actor = THREAT_DATA.nodes.find(n => n.id === incident.actor);
                  const severityColor = incident.severity === "critical" ? "#ff3e3e" : "#f59e0b";
                  const isSelected = selectedIncident?.id === incident.id;
                  return (
                    <div key={incident.id} onClick={() => setSelectedIncident(isSelected ? null : incident)}
                      style={{ padding: "8px 10px", background: isSelected ? severityColor + "12" : "#0b0f18", border: `1px solid ${isSelected ? severityColor + "40" : "#ffffff06"}`, borderRadius: 4, cursor: "pointer", transition: "all 0.15s", position: "relative", overflow: "hidden" }}>
                      <div style={{ display: "flex", alignItems: "flex-start", gap: 8, marginBottom: 3 }}>
                        <div style={{ width: 3, height: 3, borderRadius: "50%", background: severityColor, marginTop: 4, flexShrink: 0 }} />
                        <div style={{ flex: 1 }}>
                          <div style={{ fontSize: 9, fontWeight: 600, color: "#ffffffaa" }}>{incident.title}</div>
                          <div style={{ fontSize: 8, color: "#ffffff40", marginTop: 1 }}>{incident.date} • {actor?.label || incident.actor}</div>
                        </div>
                        <div style={{ fontSize: 7, background: severityColor + "20", color: severityColor, padding: "2px 5px", borderRadius: 2, flexShrink: 0 }}>{incident.severity.toUpperCase()}</div>
                      </div>
                      <div style={{ fontSize: 8, color: "#ffffff60", lineHeight: 1.4 }}>{incident.description.substring(0, 120)}...</div>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Incident Details */}
            <div>
              {selectedIncident ? (
                <div style={{ background: "#0b0f18", border: "1px solid #ffffff08", borderRadius: 6, padding: 10, maxHeight: 450, overflowY: "auto" }}>
                  <div style={{ fontSize: 8, color: INCIDENT_STATS.by_severity?.[selectedIncident.severity] ? "#ff3e3e" : "#f59e0b", letterSpacing: "0.15em", marginBottom: 8, textTransform: "uppercase" }}>INCIDENT DETAILS</div>
                  <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                    <div>
                      <div style={{ fontSize: 7, color: "#ffffff40", letterSpacing: "0.1em", marginBottom: 2 }}>TITLE</div>
                      <div style={{ fontSize: 10, fontWeight: 600, color: "#ffffffcc" }}>{selectedIncident.title}</div>
                    </div>
                    <div>
                      <div style={{ fontSize: 7, color: "#ffffff40", letterSpacing: "0.1em", marginBottom: 2 }}>ACTOR/ATTRIBUTION</div>
                      <div style={{ fontSize: 9, color: "#ff3e3e" }}>{THREAT_DATA.nodes.find(n => n.id === selectedIncident.actor)?.label || selectedIncident.actor}</div>
                    </div>
                    <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 4 }}>
                      <div>
                        <div style={{ fontSize: 7, color: "#ffffff40", letterSpacing: "0.1em", marginBottom: 2 }}>DATE</div>
                        <div style={{ fontSize: 9, color: "#ffffffaa" }}>{selectedIncident.date}</div>
                      </div>
                      <div>
                        <div style={{ fontSize: 7, color: "#ffffff40", letterSpacing: "0.1em", marginBottom: 2 }}>SEVERITY</div>
                        <div style={{ fontSize: 9, color: selectedIncident.severity === "critical" ? "#ff3e3e" : "#f59e0b", fontWeight: 600 }}>{selectedIncident.severity.toUpperCase()}</div>
                      </div>
                    </div>
                    <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 4 }}>
                      <div>
                        <div style={{ fontSize: 7, color: "#ffffff40", letterSpacing: "0.1em", marginBottom: 2 }}>COUNTRY</div>
                        <div style={{ fontSize: 9, color: "#3b82f6" }}>{selectedIncident.country}</div>
                      </div>
                      <div>
                        <div style={{ fontSize: 7, color: "#ffffff40", letterSpacing: "0.1em", marginBottom: 2 }}>TYPE</div>
                        <div style={{ fontSize: 9, color: "#a855f7" }}>{selectedIncident.type}</div>
                      </div>
                    </div>
                    <div>
                      <div style={{ fontSize: 7, color: "#ffffff40", letterSpacing: "0.1em", marginBottom: 2 }}>DESCRIPTION</div>
                      <div style={{ fontSize: 9, color: "#ffffffaa", lineHeight: 1.6 }}>{selectedIncident.description}</div>
                    </div>
                    <div>
                      <div style={{ fontSize: 7, color: "#ffffff40", letterSpacing: "0.1em", marginBottom: 2 }}>VICTIMS</div>
                      <div style={{ fontSize: 9, color: "#10b981" }}>{selectedIncident.victims}</div>
                    </div>
                  </div>
                </div>
              ) : (
                <div style={{ background: "#0b0f18", border: "1px dashed #ffffff08", borderRadius: 6, padding: 20, textAlign: "center", display: "flex", flexDirection: "column", justifyContent: "center", alignItems: "center", minHeight: 200 }}>
                  <div style={{ fontSize: 9, color: "#ffffff35", lineHeight: 1.6 }}>Select an incident from the timeline to view detailed information including attribution, timeline, targets, and response.</div>
                </div>
              )}
            </div>
          </div>

          {/* Incidents by Actor */}
          <div>
            <div style={{ fontSize: 8, color: "#ffffff35", letterSpacing: "0.15em", marginBottom: 4 }}>INCIDENTS BY THREAT ACTOR</div>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(150px, 1fr))", gap: 4 }}>
              {actors.map((actor) => {
                const incidentCount = CYBER_INCIDENTS.filter(inc => inc.actor === actor.id).length;
                if (incidentCount === 0) return null;
                const actorIncidents = CYBER_INCIDENTS.filter(inc => inc.actor === actor.id);
                const criticalCount = actorIncidents.filter(inc => inc.severity === "critical").length;
                return (
                  <div key={actor.id} style={{ background: "#0b0f18", border: "1px solid #ff3e3e15", borderRadius: 5, padding: 10 }}>
                    <div style={{ fontSize: 9, fontWeight: 600, color: "#ff3e3ecc", marginBottom: 4 }}>{actor.label}</div>
                    <div style={{ fontSize: 14, fontWeight: 700, color: "#ff3e3e", marginBottom: 2 }}>{incidentCount}</div>
                    <div style={{ fontSize: 8, color: "#ffffff40", marginBottom: 2 }}>Operations</div>
                    {criticalCount > 0 && <div style={{ fontSize: 8, color: "#f59e0b" }}>\u26A0 {criticalCount} Critical</div>}
                    <div style={{ fontSize: 7, color: "#ffffff25", marginTop: 4 }}>{actorIncidents.slice(0, 2).map(inc => inc.title).join(" • ")}</div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}

      {/* ═══ C5ISR VIEW ═══ */}
      {activeView === "c5isr" && (
        <div style={{ position: "absolute", top: 78, left: 224, right: 10, bottom: 30, display: "flex", flexDirection: "column", gap: 8, overflowY: "auto", padding: "8px 0" }}>
          {/* Domain hex grid */}
          <div style={{ fontSize: 8, color: "#ffffff35", letterSpacing: "0.15em", marginBottom: 2 }}>C5ISR OPERATIONAL STATUS MATRIX</div>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 6 }}>
            {C5ISR_DOMAINS.map((d) => {
              const isSel = selectedDomain === d.id;
              const statusBg = d.status === "CRITICAL" ? "#ff3e3e" : d.status === "ELEVATED" ? "#f59e0b" : d.status === "DEGRADED" ? "#f97316" : "#10b981";
              return (
                <div key={d.id} onClick={() => { setSelectedDomain(isSel ? null : d.id); setSelectedCrossThreat(null); }}
                  style={{ padding: "10px 12px", background: isSel ? d.color + "12" : "#0b0f18", border: `1px solid ${isSel ? d.color + "40" : "#ffffff08"}`, borderRadius: 7, cursor: "pointer", transition: "all 0.2s", position: "relative", overflow: "hidden" }}>
                  {/* Status indicator bar */}
                  <div style={{ position: "absolute", top: 0, left: 0, right: 0, height: 2, background: statusBg, opacity: 0.7 }} />
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "start" }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                      <span style={{ fontSize: 16 }}>{d.icon}</span>
                      <div>
                        <div style={{ fontSize: 10, fontWeight: 700, color: isSel ? d.color : "#ffffffcc" }}>{d.label}</div>
                        <div style={{ fontSize: 7, color: "#ffffff35", letterSpacing: "0.1em" }}>{d.short}</div>
                      </div>
                    </div>
                    <div style={{ padding: "2px 6px", borderRadius: 3, background: statusBg + "20", color: statusBg, fontSize: 7, fontWeight: 700, letterSpacing: "0.05em" }}>{d.status}</div>
                  </div>
                  <div style={{ marginTop: 6, fontSize: 8, color: "#ffffff45", lineHeight: 1.4 }}>{d.description.slice(0, 80)}...</div>
                  <div style={{ marginTop: 6, display: "flex", gap: 4 }}>
                    <span style={{ fontSize: 7, color: "#ffffff30" }}>{d.assets.length} assets</span>
                    <span style={{ fontSize: 7, color: "#ff3e3e80" }}>{d.threats.length} threats</span>
                  </div>
                </div>
              );
            })}
          </div>

          {/* Selected domain detail */}
          {selectedDomain && (() => {
            const d = C5ISR_DOMAINS.find((x) => x.id === selectedDomain);
            if (!d) return null;
            const statusBg = d.status === "CRITICAL" ? "#ff3e3e" : d.status === "ELEVATED" ? "#f59e0b" : d.status === "DEGRADED" ? "#f97316" : "#10b981";
            return (
              <div style={{ background: "#0b0f18", border: `1px solid ${d.color}20`, borderRadius: 8, padding: 16 }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <span style={{ fontSize: 22 }}>{d.icon}</span>
                    <div>
                      <div style={{ fontSize: 14, fontWeight: 700, color: d.color }}>{d.label} ({d.short})</div>
                      <div style={{ fontSize: 9, color: "#ffffff50" }}>{d.description}</div>
                    </div>
                  </div>
                  <div style={{ padding: "3px 10px", borderRadius: 4, background: statusBg + "20", color: statusBg, fontSize: 9, fontWeight: 700 }}>{d.status}</div>
                </div>

                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 12 }}>
                  {/* Assets */}
                  <div>
                    <div style={{ fontSize: 7, color: "#ffffff30", letterSpacing: "0.15em", marginBottom: 6 }}>OPERATIONAL ASSETS ({d.assets.length})</div>
                    <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                      {d.assets.map((a, i) => {
                        const aColor = a.status === "ACTIVE" ? "#10b981" : a.status === "ELEVATED" ? "#f59e0b" : a.status === "DEGRADED" ? "#ff3e3e" : a.status === "DEPLOYING" ? "#3b82f6" : "#8b5cf6";
                        return (
                          <div key={i} style={{ padding: "6px 8px", background: "#070a10", border: "1px solid #ffffff06", borderRadius: 4 }}>
                            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                              <div style={{ fontSize: 9, color: "#ffffffcc", fontWeight: 600 }}>{a.name}</div>
                              <div style={{ padding: "1px 5px", borderRadius: 2, background: aColor + "18", color: aColor, fontSize: 6, fontWeight: 700 }}>{a.status}</div>
                            </div>
                            <div style={{ fontSize: 8, color: "#ffffff40", marginTop: 2 }}>{a.detail}</div>
                          </div>
                        );
                      })}
                    </div>
                  </div>

                  {/* Active Threats */}
                  <div>
                    <div style={{ fontSize: 7, color: "#ff3e3e80", letterSpacing: "0.15em", marginBottom: 6 }}>ACTIVE THREATS ({d.threats.length})</div>
                    <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                      {d.threats.map((t, i) => (
                        <div key={i} style={{ padding: "6px 8px", background: "#ff3e3e08", border: "1px solid #ff3e3e12", borderRadius: 4, fontSize: 9, color: "#ff3e3ecc", lineHeight: 1.4 }}>
                          <span style={{ marginRight: 4 }}>{"\u26A0"}</span>{t}
                        </div>
                      ))}
                    </div>
                  </div>

                  {/* Cross-domain connections */}
                  <div>
                    <div style={{ fontSize: 7, color: "#ffffff30", letterSpacing: "0.15em", marginBottom: 6 }}>CROSS-DOMAIN LINKS</div>
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 4 }}>
                      {d.connections.map((cId) => {
                        const cd = C5ISR_DOMAINS.find((x) => x.id === cId);
                        return cd ? (
                          <button key={cId} onClick={(e) => { e.stopPropagation(); setSelectedDomain(cId); }}
                            style={{ padding: "4px 8px", borderRadius: 4, background: cd.color + "12", border: `1px solid ${cd.color}25`, color: cd.color, fontSize: 8, fontFamily: "inherit", cursor: "pointer", display: "flex", alignItems: "center", gap: 4 }}>
                            <span style={{ fontSize: 10 }}>{cd.icon}</span>{cd.label}
                          </button>
                        ) : null;
                      })}
                    </div>
                    {/* Dependency diagram */}
                    <svg viewBox="0 0 200 120" style={{ width: "100%", marginTop: 8 }}>
                      <defs><filter id="cGlow"><feGaussianBlur stdDeviation="2" /><feMerge><feMergeNode /><feMergeNode in="SourceGraphic" /></feMerge></filter></defs>
                      {/* Center node */}
                      <circle cx="100" cy="60" r="18" fill={d.color + "20"} stroke={d.color} strokeWidth="1.5" filter="url(#cGlow)" />
                      <text x="100" y="57" textAnchor="middle" fontSize="14">{d.icon}</text>
                      <text x="100" y="70" textAnchor="middle" fill={d.color} fontSize="6" fontFamily="'JetBrains Mono'">{d.short}</text>
                      {/* Connected nodes */}
                      {d.connections.map((cId, i) => {
                        const cd = C5ISR_DOMAINS.find((x) => x.id === cId);
                        if (!cd) return null;
                        const angle = (i / d.connections.length) * 2 * Math.PI - Math.PI / 2;
                        const cx = 100 + Math.cos(angle) * 45;
                        const cy = 60 + Math.sin(angle) * 40;
                        return (
                          <g key={cId}>
                            <line x1="100" y1="60" x2={cx} y2={cy} stroke={cd.color + "40"} strokeWidth="0.8" strokeDasharray="3,2" />
                            <circle cx={cx} cy={cy} r="12" fill={cd.color + "15"} stroke={cd.color + "60"} strokeWidth="1" />
                            <text x={cx} y={cy - 1} textAnchor="middle" fontSize="10">{cd.icon}</text>
                            <text x={cx} y={cy + 9} textAnchor="middle" fill={cd.color} fontSize="5" fontFamily="'JetBrains Mono'">{cd.short}</text>
                          </g>
                        );
                      })}
                    </svg>
                  </div>
                </div>
              </div>
            );
          })()}

          {/* Cross-domain threats */}
          <div>
            <div style={{ fontSize: 8, color: "#ffffff35", letterSpacing: "0.15em", marginBottom: 6 }}>CROSS-DOMAIN THREAT ASSESSMENT</div>
            <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
              {C5ISR_CROSS_DOMAIN_THREATS.map((t) => {
                const isSel = selectedCrossThreat === t.id;
                return (
                  <div key={t.id} onClick={() => setSelectedCrossThreat(isSel ? null : t.id)}
                    style={{ padding: "10px 12px", background: isSel ? "#ff3e3e08" : "#0b0f18", border: `1px solid ${isSel ? "#ff3e3e25" : "#ffffff06"}`, borderRadius: 6, cursor: "pointer", transition: "all 0.2s" }}>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                        <span style={{ padding: "2px 6px", borderRadius: 3, background: SEVERITY_COLORS[t.severity] + "18", color: SEVERITY_COLORS[t.severity], fontSize: 7, fontWeight: 700, textTransform: "uppercase" }}>{t.severity}</span>
                        <span style={{ fontSize: 11, fontWeight: 600, color: isSel ? "#ff3e3e" : "#ffffffbb" }}>{t.name}</span>
                      </div>
                      <div style={{ display: "flex", gap: 3 }}>
                        {t.domains.map((dId) => {
                          const dd = C5ISR_DOMAINS.find((x) => x.id === dId);
                          return dd ? <span key={dId} title={dd.label} style={{ fontSize: 10 }}>{dd.icon}</span> : null;
                        })}
                      </div>
                    </div>
                    {isSel && (
                      <div style={{ marginTop: 8, borderTop: "1px solid #ffffff08", paddingTop: 8 }}>
                        <div style={{ fontSize: 10, color: "#ffffff70", lineHeight: 1.6, marginBottom: 8 }}>{t.description}</div>
                        <div style={{ display: "flex", gap: 8 }}>
                          <div>
                            <div style={{ fontSize: 7, color: "#ffffff30", letterSpacing: "0.1em", marginBottom: 3 }}>AFFECTED DOMAINS</div>
                            <div style={{ display: "flex", gap: 3, flexWrap: "wrap" }}>
                              {t.domains.map((dId) => { const dd = C5ISR_DOMAINS.find((x) => x.id === dId); return dd ? <span key={dId} style={{ padding: "2px 6px", borderRadius: 3, background: dd.color + "15", color: dd.color, fontSize: 8 }}>{dd.icon} {dd.label}</span> : null; })}
                            </div>
                          </div>
                          <div>
                            <div style={{ fontSize: 7, color: "#ffffff30", letterSpacing: "0.1em", marginBottom: 3 }}>ATTRIBUTED ACTORS</div>
                            <div style={{ display: "flex", gap: 3, flexWrap: "wrap" }}>
                              {t.actors.map((a) => <span key={a} style={{ padding: "2px 6px", borderRadius: 3, background: "#ff3e3e15", color: "#ff3e3ecc", fontSize: 8 }}>{a}</span>)}
                            </div>
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}

      {/* BOTTOM */}
      <div style={{ position: "absolute", bottom: 4, right: 14, zIndex: 10, fontSize: 7, color: "#ffffff15", textAlign: "right" }}>
        NEXUS CTI v4.0 \u2022 C5ISR ENABLED \u2022 GRAPH \u2022 TIMELINE \u2022 HEATMAP \u2022 KILL CHAIN \u2022 C5ISR
      </div>

      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600;700&display=swap');
        @keyframes pulse{0%,100%{opacity:1}50%{opacity:0.3}}
        ::-webkit-scrollbar{width:3px}::-webkit-scrollbar-track{background:transparent}::-webkit-scrollbar-thumb{background:#ffffff12;border-radius:2px}
        *{box-sizing:border-box}
      `}</style>
    </div>
  );
}