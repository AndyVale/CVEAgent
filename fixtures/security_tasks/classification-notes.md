# Security-task taxonomy: 50 evidence-reviewed CVE classifications

Second review: **2026-11-13**. Each case has three concise explanation bullets that explicitly justify every retained semantic ID, with a source linked beside each bullet. Bullets can wrap differently across viewers.

These are independently researched reference annotations, not CVEAgent predictions or a measured agent run. The same 50 identifiers and ordering are retained.

Taxonomy: [92 fixed definitions](taxonomy.json), SHA-256 `91ea498d49263376ceef7682481d2a19aa3617a8772f6d6483695d05eac58ef0`. Expected data: [expected-classification.json](expected-classification.json).

180 label selections; 48/50 multi-label cases; 49/92 nodes selected directly. Unselected nodes are coverage gaps, not classifier failures.

## Evidence policy

Read the explanation as the mapping from a specific sourced fact to each ID. The taxonomy definitions and hierarchy are unchanged. Select all supported mechanisms and capabilities, suppress selected ancestors under `most_specific`, and retain a general parent when the evidence does not establish a child. A mechanism is not guessed from an impact alone.

Vendor/CNA statements and original technical reproductions are evidence; CWE assignments, CVSS scores and another fixture’s labels are not sufficient by themselves. Explicitly documented conditional variants and attributed same-CVE outcomes remain eligible, with their conditions stated. Generic RCE does not imply every post-exploitation capability. Separate-CVE chain effects, uncertain attribution and undemonstrated extra privileges are excluded.

Existing administration, console access and reachable services are prerequisites when stated. Application administration, container root and system root are distinguished. Running a native executable does not itself meet `NativeProcessExecution`, which requires native payload/control-flow execution inside the affected process.

## Changes from the previous annotations

The review changes five cases: five old selections are removed and two broader parent selections are added, reducing 183 selections to 180. All other label sets are retained after review. The taxonomy itself remains at 92 nodes.

| CVE | Decision and reason |
| --- | --- |
| CVE-2021-27104 | Removed ShellSyntaxInjection: first-party evidence establishes OS commands but not shell grammar; no mechanism is guessed from the capability alone. |
| CVE-2022-40765 | Replaced ShellSyntaxInjection with InterpretationFailure: the vendor establishes command injection but discloses no shell grammar. |
| CVE-2024-12686 | Replaced ShellSyntaxInjection with InterpretationFailure: the vendor establishes command injection through upload but discloses no shell grammar or file-content execution. |
| CVE-2022-3236 | Removed NativeProcessExecution: delivered/launched ELF malware does not prove native instructions or control-flow hijacking inside the affected process under this label’s definition. |
| CVE-2018-9206 | Removed OSCommandExecution: the currently readable primary disclosure establishes executable PHP upload but not an OS-process invocation; generic runtime execution is insufficient. |

Source corrections: the Trend Micro case now cites the bulletin that actually lists CVE-2021-36741 (KA-0012213). Obsolete, inaccessible or redundant links are replaced/omitted where a directly checked primary source supports the retained claims.

## 01. CVE-2021-27103

- `OutboundRequestRedirection`: Mandiant identifies server-side request forgery through a crafted POST. [S1](https://cloud.google.com/blog/topics/threat-intelligence/accellion-fta-exploited-for-data-theft-and-extortion/)
- The FTA server therefore initiates attacker-directed communication, meeting this label’s definition. [S1](https://cloud.google.com/blog/topics/threat-intelligence/accellion-fta-exploited-for-data-theft-and-extortion/)
- No standalone disclosure, execution or protected-network crossing is established; multi-CVE campaign effects are excluded. [S1](https://cloud.google.com/blog/topics/threat-intelligence/accellion-fta-exploited-for-data-theft-and-extortion/)

## 02. CVE-2024-27443

- `BrowserContentInjection`: Zimbra identifies an XSS defect in calendar invites, where supplied invite content becomes active browser content. [S1](https://wiki.zimbra.com/wiki/Zimbra_Releases/10.0.7#Security_Fixes)
- `BrowserOriginExecution`: the script runs in the affected webmail origin when the victim views the malicious content. [S1](https://wiki.zimbra.com/wiki/Zimbra_Releases/10.0.7#Security_Fixes)
- These are the cause and browser capability of the same XSS; server-side execution, credential theft and account impersonation are not established. [S1](https://wiki.zimbra.com/wiki/Zimbra_Releases/10.0.7#Security_Fixes)

## 03. CVE-2018-7445

- `NativeBoundsViolation`: Core Security shows unchecked NetBIOS name copies overflowing stack buffers; the overwritten saved registers/return address justify `ProtectedStateChange`. [S1](https://www.coresecurity.com/core-labs/advisories/mikrotik-routeros-smb-buffer-overflow)
- `NativeProcessExecution`: the demonstrated ROP chain redirects control to native shellcode in the SMB process. [S1](https://www.coresecurity.com/core-labs/advisories/mikrotik-routeros-smb-buffer-overflow)
- `OSCommandExecution`: that payload starts a shell accepting arbitrary commands; the reachable SMB service is required, but authentication is not. [S1](https://www.coresecurity.com/core-labs/advisories/mikrotik-routeros-smb-buffer-overflow)

## 04. CVE-2020-14864

- `ResourcePathEscape`: the discoverer supplies an absolute system path to a parameter intended to select a theme-logo preview. [S1](https://www.exploit-db.com/exploits/48964)
- `SystemDataDisclosure`: the documented response exposes system-file contents, including the demonstrated /etc/passwd target. [S1](https://www.exploit-db.com/exploits/48964)
- Access to the administration interface is a prerequisite; an ordinary file read does not establish code inclusion, execution or newly gained administrative authority. [S1](https://www.exploit-db.com/exploits/48964)

## 05. CVE-2021-30632

- `NativeTypeConfusion`: V8 retains incompatible object/array representation assumptions after a property-map change; the resulting array accesses justify `NativeBoundsViolation`. [S1](https://googleprojectzero.github.io/0days-in-the-wild/0day-RCAs/2021/CVE-2021-30632.html)
- `SystemDataDisclosure` and `ProtectedStateChange`: Project Zero describes absolute native-memory read/write primitives built from the initial corruption. [S1](https://googleprojectzero.github.io/0days-in-the-wild/0day-RCAs/2021/CVE-2021-30632.html)
- `NativeProcessExecution`: the exploit overwrites a WebAssembly function body with a native payload and calls it; the separate sandbox-escape CVE is excluded. [S1](https://googleprojectzero.github.io/0days-in-the-wild/0day-RCAs/2021/CVE-2021-30632.html)

## 06. CVE-2021-44026

- `CrossRequestStateMixing`: mail and contact searches reuse conflicting session state; attacker-controlled sort/search data then alters SQL structure, justifying `QueryStructureInjection`. [S1](https://pentest-tools.com/blog/roundcube-exfiltrating-emails-with-cve-2021-44026)
- `CredentialRecovery`: the reproduced authenticated attack extracts session IDs and secrets and reconstructs usable session cookies. [S1](https://pentest-tools.com/blog/roundcube-exfiltrating-emails-with-cve-2021-44026)
- `UserAccountImpersonation` and `PrivateDataDisclosure`: those cookies are used to act as other users and read their mail; authentication is a prerequisite, not a bypass attributed to this CVE. [S1](https://pentest-tools.com/blog/roundcube-exfiltrating-emails-with-cve-2021-44026)

## 07. CVE-2016-9079

- `NativeLifetimeViolation`: Mozilla explicitly identifies a use-after-free in SVG Animation. [S1](https://www.mozilla.org/en-US/security/advisories/mfsa2016-92/)
- `NativeProcessExecution`: Mozilla describes a working remote-code-execution exploit targeting the native Firefox/Tor Browser process on Windows. [S1](https://www.mozilla.org/en-US/security/advisories/mfsa2016-92/)
- The selected execution scope is the affected user-mode browser process; the advisory does not establish sandbox escape or elevated system authority. [S1](https://www.mozilla.org/en-US/security/advisories/mfsa2016-92/)

## 08. CVE-2020-7961

- `UnsafeObjectRestoration`: JSONWS reconstructs attacker-selected classes and invokes setters; the c3p0 gadget initiates an attacker-selected connection, justifying `OutboundRequestRedirection`. [S1](https://www.synacktiv.com/en/publications/how-to-exploit-liferay-cve-2020-7961-quick-journey-to-poc.html)
- `UntrustedComponentSelection`: the published reproduction loads the attacker-hosted EvilObject class instead of a trusted application component. [S1](https://www.synacktiv.com/en/publications/how-to-exploit-liferay-cve-2020-7961-quick-journey-to-poc.html)
- `LanguageRuntimeExecution` and `OSCommandExecution`: its Java constructor runs in Liferay and invokes /bin/sh; existing service-user permissions do not prove administrative authority. [S1](https://www.synacktiv.com/en/publications/how-to-exploit-liferay-cve-2020-7961-quick-journey-to-poc.html)

## 09. CVE-2021-25297

- `ShellSyntaxInjection`: the switch wizard inserts the supplied ip_address into a shell command without safe quoting, as shown in Fastly’s CVE-specific analysis. [S1](https://www.fastly.com/blog/anatomy-of-a-command-injection-cve-2021-25296-7-8-with-metasploit-module-and)
- `OSCommandExecution`: breaking that quoting lets the authenticated attacker append commands executed through PHP exec. [S1](https://www.fastly.com/blog/anatomy-of-a-command-injection-cve-2021-25296-7-8-with-metasploit-module-and)
- The reproduced shell uses the Apache account; being authenticated is a prerequisite and does not establish an authentication bypass or root authority. [S1](https://www.fastly.com/blog/anatomy-of-a-command-injection-cve-2021-25296-7-8-with-metasploit-module-and)

## 10. CVE-2021-27104

- `OSCommandExecution`: Mandiant attributes OS-command execution through crafted POST requests to this CVE. [S1](https://cloud.google.com/blog/topics/threat-intelligence/accellion-fta-exploited-for-data-theft-and-extortion/)
- Its CVE-specific account does not establish shell separators, substitutions or equivalent grammar. [S1](https://cloud.google.com/blog/topics/threat-intelligence/accellion-fta-exploited-for-data-theft-and-extortion/)
- The shell-injection label is removed without guessing a mechanism or inheriting campaign-wide webshell and theft effects. [S1](https://cloud.google.com/blog/topics/threat-intelligence/accellion-fta-exploited-for-data-theft-and-extortion/)

## 11. CVE-2021-20028

- `QueryStructureInjection`: CrowdStrike reproduces SQL injection on affected SRA firmware and explicitly corrects the attribution to CVE-2021-20028. [S1](https://www.crowdstrike.com/en-us/blog/how-ecrime-groups-leverage-sonicwall-vulnerability-cve-2019-7481/)
- `CredentialRecovery`: its own testing extracts authentication credentials from active sessions, including without Virtual Assist enabled. [S1](https://www.crowdstrike.com/en-us/blog/how-ecrime-groups-leverage-sonicwall-vulnerability-cve-2019-7481/)
- The title’s older CVE is not the final attribution; no successful user impersonation or additional authority is inferred from credential availability. [S1](https://www.crowdstrike.com/en-us/blog/how-ecrime-groups-leverage-sonicwall-vulnerability-cve-2019-7481/)

## 12. CVE-2021-44228

- `ServerCodeInterpretation`: attacker-controlled log text becomes a JNDI lookup expression rather than remaining literal log data. [S1](https://logging.apache.org/security.html#CVE-2021-44228)
- `OutboundRequestRedirection` and `UntrustedComponentSelection`: Apache documents contacting attacker-controlled LDAP/JNDI endpoints and loading code from them. [S1](https://logging.apache.org/security.html#CVE-2021-44228)
- `LanguageRuntimeExecution`: that loaded code executes in the application’s Java runtime in susceptible environments; OS-command invocation and root authority are not established by this advisory alone. [S1](https://logging.apache.org/security.html#CVE-2021-44228)

## 13. CVE-2020-1027

- `NativeBoundsViolation` and `ProtectedStateChange`: unchecked UNICODE_STRING capacity produces a heap overflow, then a documented write-what-where primitive. [S1](https://googleprojectzero.github.io/0days-in-the-wild/0day-RCAs/2020/CVE-2020-1027.html) [S2](https://projectzero.google/2021/01/in-wild-series-windows-exploits.html)
- `SystemDataDisclosure` and `NativeProcessExecution`: the analyzed exploit exposes execution-context/stack data and uses code reuse to redirect native control flow in CSRSS. [S2](https://projectzero.google/2021/01/in-wild-series-windows-exploits.html)
- `AdministrativeAuthority` and `ExecutionSandboxEscape`: this is the Windows exploit stage that moves a compromised renderer into SYSTEM user-mode execution, rather than a kernel-execution claim. [S2](https://projectzero.google/2021/01/in-wild-series-windows-exploits.html)

## 14. CVE-2023-23529

- `NativeTypeConfusion`: Apple identifies incompatible native WebKit types and a fix adding checks. [S1](https://support.apple.com/en-us/102803)
- `NativeProcessExecution`: Apple states that malicious web content can obtain arbitrary code execution through that WebKit memory-safety defect. [S1](https://support.apple.com/en-us/102803)
- The supported context is the affected user-mode WebKit process; Apple’s separate kernel vulnerability is not attributed to this CVE. [S1](https://support.apple.com/en-us/102803)

## 15. CVE-2025-11953

- `MaintenanceSurfaceExposure`: JFrog identifies the development server’s default external-interface binding and unauthenticated /open-url endpoint. [S1](https://jfrog.com/blog/cve-2025-11953-critical-react-native-community-cli-vulnerability/)
- `ShellSyntaxInjection` and `OSCommandExecution`: on Windows, the supplied value enters cmd/start command grammar and runs attacker-selected commands. [S1](https://jfrog.com/blog/cve-2025-11953-critical-react-native-community-cli-vulnerability/)
- `StoredStateModification`: JFrog demonstrates a command creating a local file; the demonstrated Windows path does not establish identical behavior on every supported OS. [S1](https://jfrog.com/blog/cve-2025-11953-critical-react-native-community-cli-vulnerability/)

## 16. CVE-2017-8291

- `NativeTypeConfusion`: Artifex’s patch adds missing native operand-tag checks before .rsdparams treats values as dictionaries. [S1](https://github.com/ArtifexSoftware/ghostpdl/commit/04b37bbce174eed24edec7ad5b920eb93db4d47d)
- `OSCommandExecution`: the CNA record describes a crafted EPS document using the %pipe% output facility to invoke commands. [S2](https://www.cve.org/CVERecord?id=CVE-2017-8291)
- `ExecutionSandboxEscape`: the same record explicitly identifies bypass of Ghostscript’s -dSAFER boundary; native machine-code hijacking is not claimed. [S2](https://www.cve.org/CVERecord?id=CVE-2017-8291)

## 17. CVE-2022-40765

- `InterpretationFailure`: Mitel identifies command injection in MiVoice Connect’s Edge Gateway. [S1](https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-22-0007)
- `OSCommandExecution`: the vendor states that an authenticated attacker with internal-network access can execute arbitrary commands. [S1](https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-22-0007)
- The disclosed detail does not establish shell grammar, so the specific shell-injection label is removed; no authentication bypass or elevated execution identity is established. [S1](https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-22-0007)

## 18. CVE-2014-100005

- `BrowserIntentBypass`: forged HTML forms trigger DIR-600 configuration actions through an already authenticated administrator’s browser session. [S1](https://supportannouncement.us.dlink.com/security/publication.aspx?name=SAP10018)
- `StoredStateModification`: D-Link documents adding an administrator account and enabling remote management, both changes to protected configuration. [S1](https://supportannouncement.us.dlink.com/security/publication.aspx?name=SAP10018)
- `AdministrativeAuthority`: those router-administration actions use the victim administrator’s authority; they require that logged-in browser context, not a standalone login bypass. [S1](https://supportannouncement.us.dlink.com/security/publication.aspx?name=SAP10018)

## 19. CVE-2022-22954

- `ServerCodeInterpretation` and `LanguageRuntimeExecution`: the discoverer identifies unsafe FreeMarker eval of untrusted input in customError.ftl. [S1](https://srcincite.io/advisories/src-2022-0005/)
- `OSCommandExecution`: Rapid7 reproduces template expressions invoking OS programs as the horizon user. [S2](https://www.rapid7.com/blog/post/ra-cve-2022-22954-analysis/)
- `SystemDataDisclosure`: its demonstrated command returns /etc/hosts contents; root elevation requires a separate CVE and is excluded. [S2](https://www.rapid7.com/blog/post/ra-cve-2022-22954-analysis/)

## 20. CVE-2020-1472

- `RandomnessNonceMisuse` and `IdentityProofBypass`: Netlogon’s fixed zero IV enables an all-zero authentication credential without knowledge of the machine secret. [S1](https://kryptera.se/wp-content/uploads/2020/09/zerologon_v1.0.pdf)
- `ServicePeerImpersonation`, `StoredStateModification` and `NetworkCommunicationLoss`: forged machine identity permits AD computer-password resets, desynchronizing legitimate domain authentication. [S1](https://kryptera.se/wp-content/uploads/2020/09/zerologon_v1.0.pdf)
- `CredentialRecovery`, `CryptoSecretRecovery` and `AdministrativeAuthority`: Secura documents DRS extraction of usable admin hashes and the krbtgt key, then domain-admin access, given network reachability to a vulnerable DC. [S1](https://kryptera.se/wp-content/uploads/2020/09/zerologon_v1.0.pdf)

## 21. CVE-2019-0193

- `UntrustedPolicyAdmission`: DataImportHandler accepts a request-supplied dataConfig containing privileged import settings and scripts without the required trust restriction. [S1](https://issues.apache.org/jira/browse/SOLR-13669)
- `LanguageRuntimeExecution`: those supplied configuration scripts execute in Solr’s language runtime, as described by Apache. [S1](https://issues.apache.org/jira/browse/SOLR-13669)
- `OSCommandExecution`: Qualys reproduces launching an OS program; an enabled DataImportHandler is required, and intentional scripting is not relabeled as literal-data injection. [S2](https://threatprotect.qualys.com/2020/03/25/apache-solr-dataimporthandler-remote-code-execution-vulnerability-cve-2019-0193/)

## 22. CVE-2024-12686

- `InterpretationFailure`: BeyondTrust identifies command injection through an administrator’s malicious-file upload. [S1](https://www.beyondtrust.com/trust-center/security-advisories/bt24-11)
- `OSCommandExecution`: the vendor explicitly states that exploitation runs underlying operating-system commands as the site user. [S1](https://www.beyondtrust.com/trust-center/security-advisories/bt24-11)
- Shell grammar and execution of the uploaded file’s contents are not disclosed, so neither specific shell injection nor executable-content intake is selected; existing administration is a prerequisite. [S1](https://www.beyondtrust.com/trust-center/security-advisories/bt24-11)

## 23. CVE-2021-30661

- `NativeLifetimeViolation`: Apple identifies a use-after-free in WebKit Storage and fixes its memory management. [S1](https://support.apple.com/en-by/103126)
- `NativeProcessExecution`: crafted web content can obtain arbitrary code execution through that native WebKit defect. [S1](https://support.apple.com/en-by/103126)
- This supports user-mode WebKit execution; neither privileged machine execution nor crossing the browser sandbox is established by the advisory. [S1](https://support.apple.com/en-by/103126)

## 24. CVE-2021-20016

- `QueryStructureInjection`: SonicWall’s CNA description explicitly attributes attacker-controlled SQL queries to this unauthenticated SMA100 defect. [S1](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2021/20xxx/CVE-2021-20016.json)
- `CredentialRecovery`: the same description identifies exposure of passwords and session-related information. [S1](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2021/20xxx/CVE-2021-20016.json)
- No successful reuse of those secrets or new administrative authority is documented here; those additional labels are not inferred. [S1](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2021/20xxx/CVE-2021-20016.json)

## 25. CVE-2024-32113

- `OperationPermissionBypass` and `RequestInterpretationFailure`: OFBiz URL normalization lets a request reach protected ProgramExport without its required authorization. [S1](https://github.com/apache/ofbiz-framework/commit/b3b87d98dd) [S3](https://www.openwall.com/lists/oss-security/2024/05/09/1)
- `LanguageRuntimeExecution` and `OSCommandExecution`: the reachable Groovy facility executes attacker code that invokes OS programs. [S2](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/documentation/modules/exploit/multi/http/apache_ofbiz_forgot_password_directory_traversal.md)
- `AdministrativeAuthority`: Rapid7’s affected Docker example returns root inside that container; this is conditional instance authority, not host-root access or container escape. [S2](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/documentation/modules/exploit/multi/http/apache_ofbiz_forgot_password_directory_traversal.md)

## 26. CVE-2017-9822

- `UnsafeObjectRestoration`: DNN trusts the cookie’s XML type attribute, instantiating attacker-selected types and invoking their object behavior. [S1](https://blackhat.com/docs/us-17/thursday/us-17-Munoz-Friday-The-13th-JSON-Attacks-wp.pdf)
- `LanguageRuntimeExecution` and `StoredStateModification`: the original researchers’ ObjectDataProvider/FileSystemUtils gadget runs managed behavior and writes an ASPX webshell. [S1](https://blackhat.com/docs/us-17/thursday/us-17-Munoz-Friday-The-13th-JSON-Attacks-wp.pdf)
- `OSCommandExecution`: command execution on DNN web servers is separately documented; later DNN variants and unsupported authority claims are excluded. [S2](https://www.nsa.gov/portals/75/documents/what-we-do/cybersecurity/professional-resources/csa-dotnetnuke.pdf)

## 27. CVE-2021-22894

- `NativeBoundsViolation`: the CNA record specifically identifies a buffer overflow in Pulse Connect Secure’s meeting-room handling. [S1](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2021-22894)
- `CodeExecution`: the record establishes arbitrary code execution but does not identify a sufficiently precise execution runtime. [S1](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2021-22894)
- `AdministrativeAuthority`: execution is explicitly as root; existing remote authentication and a vulnerable meeting-room implementation are prerequisites. [S1](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2021-22894)

## 28. CVE-2026-59310

- `ResourcePathEscape` and `StoredStateModification`: attacker-controlled syslog fields escape the log directory and create protected files; newline-created cron records justify `MessageControlInjection`. [S1](https://www.coresecurity.com/core-labs/exploits/vmware-vcenter-server-syslog-directory-traversal-remote-code-execution) [S2](https://github.com/zgsfsec/CVE-2026-59310-POC)
- `OSCommandExecution` and `AdministrativeAuthority`: the documented cron technique executes attacker-selected commands as root. [S1](https://www.coresecurity.com/core-labs/exploits/vmware-vcenter-server-syslog-directory-traversal-remote-code-execution) [S2](https://github.com/zgsfsec/CVE-2026-59310-POC)
- `TrustedOutputSubstitution`: the separate demonstrated VAMI variant writes content into the appliance’s web directory and retrieves it through the trusted HTTP service. [S1](https://www.coresecurity.com/core-labs/exploits/vmware-vcenter-server-syslog-directory-traversal-remote-code-execution) [S2](https://github.com/zgsfsec/CVE-2026-59310-POC)

## 29. CVE-2009-4324

- `NativeLifetimeViolation`: the Reader/Acrobat media.newPlayer flaw reuses a freed native object, as identified by the exploit authors. [S2](https://www.rapid7.com/db/modules/exploit/windows/fileformat/adobe_media_newplayer/)
- `NativeProcessExecution`: Rapid7’s exploit uses a PDF heap spray and native shellcode in the affected Reader process. [S3](https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/windows/fileformat/adobe_media_newplayer.rb)
- `ProcessTermination`: Adobe explicitly reports a crash capability; later payload actions and elevated system authority are not inferred. [S1](https://www.adobe.com/support/security/advisories/apsa09-07.html)

## 30. CVE-2018-15961

- `ExecutableContentIntake` and `LanguageRuntimeExecution`: ColdFusion accepts JSP uploads that are subsequently executed by its Java web runtime. [S1](https://www.volexity.com/blog/2018/11/08/active-exploitation-of-newly-patched-coldfusion-vulnerability-cve-2018-15961/)
- `ResourcePathEscape` and `StoredStateModification`: Volexity documents the writable path parameter escaping the intended upload location and actual webshell file creation. [S1](https://www.volexity.com/blog/2018/11/08/active-exploitation-of-newly-patched-coldfusion-vulnerability-cve-2018-15961/)
- `OSCommandExecution`: the observed JSP webshell runs OS commands; no root authority is established by the disclosed attack. [S1](https://www.volexity.com/blog/2018/11/08/active-exploitation-of-newly-patched-coldfusion-vulnerability-cve-2018-15961/)

## 31. CVE-2019-11001

- `ShellSyntaxInjection`: the discoverer’s TestEmail payload places shell substitution syntax into the addr1 field. [S2](https://github.com/mcw0/PoC/blob/master/Reolink-IPC-RCE.py)
- `OSCommandExecution`: the camera executes the supplied commands, rather than merely treating the value as an email address. [S1](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2019/11xxx/CVE-2019-11001.json) [S2](https://github.com/mcw0/PoC/blob/master/Reolink-IPC-RCE.py)
- `AdministrativeAuthority`: the CVE record identifies execution as root on the camera; existing application-admin authentication is required. [S1](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2019/11xxx/CVE-2019-11001.json)

## 32. CVE-2016-6366

- `NativeBoundsViolation`: Cisco identifies a buffer overflow reached by crafted IPv4 SNMP packets. [S1](https://www.cisco.com/c/en/us/support/docs/csa/cisco-sa-20160817-asa-snmp.html)
- `CodeExecution` and `AdministrativeAuthority`: Cisco explicitly permits arbitrary code execution with full system control, but does not establish a narrower runtime. [S1](https://www.cisco.com/c/en/us/support/docs/csa/cisco-sa-20160817-asa-snmp.html)
- `ProcessTermination`: device reload is a separately stated outcome; an enabled SNMP interface and the required community string or SNMPv3 credentials are prerequisites. [S1](https://www.cisco.com/c/en/us/support/docs/csa/cisco-sa-20160817-asa-snmp.html)

## 33. CVE-2021-36741

- `VulnerabilityMechanism`: Trend Micro identifies an input-validation defect permitting arbitrary upload, but discloses no more specific mechanism matching the fixed taxonomy. [S1](https://success.trendmicro.com/en-US/solution/KA-0012213)
- `StoredStateModification`: successful upload creates attacker-supplied files on the affected installation. [S1](https://success.trendmicro.com/en-US/solution/KA-0012213)
- Management-console login is required. Upload alone does not establish execution of file contents, and the chained privilege-escalation CVE-2021-36742 is excluded. [S1](https://success.trendmicro.com/en-US/solution/KA-0012213)

## 34. CVE-2015-1427

- `VulnerabilityMechanism` and `ExecutionSandboxEscape`: Elasticsearch’s intended Groovy scripting facility fails to enforce its execution sandbox, a mechanism outside the named leaf families. [S1](https://github.com/elastic/elasticsearch/issues/9655)
- `LanguageRuntimeExecution`: attacker-supplied Groovy runs in the affected JVM despite the intended scripting restrictions. [S1](https://github.com/elastic/elasticsearch/issues/9655)
- `OSCommandExecution`: the recorded exploit uses Java Runtime.exec to launch OS commands; intentional script input is not itself a literal-data injection defect. [S1](https://github.com/elastic/elasticsearch/issues/9655)

## 35. CVE-2020-15999

- `NativeSizeArithmeticFailure`: FreeType truncates PNG dimensions to 16 bits for allocation, then uses the original wider dimensions for decoding. [S1](https://googleprojectzero.github.io/0days-in-the-wild/0day-RCAs/2020/CVE-2020-15999.html)
- `NativeBoundsViolation` and `ProtectedStateChange`: Project Zero describes resulting heap writes outside the bitmap allocation. [S1](https://googleprojectzero.github.io/0days-in-the-wild/0day-RCAs/2020/CVE-2020-15999.html)
- `ProcessTermination`: the provided font reproduces a crash in an ASAN build; this does not by itself establish a working native-code payload or sandbox escape. [S1](https://googleprojectzero.github.io/0days-in-the-wild/0day-RCAs/2020/CVE-2020-15999.html)

## 36. CVE-2018-19943

- `BrowserContentInjection`: QNAP identifies this specific File Station CVE as cross-site scripting that injects malicious code. [S1](https://www.qnap.com/en/security-advisory/qsa-20-01)
- `BrowserOriginExecution`: that active content executes in the affected File Station web origin. [S1](https://www.qnap.com/en/security-advisory/qsa-20-01)
- The adjacent command-injection CVE-2018-19949 is a separate defect; server-side command execution is not assigned to this XSS. [S1](https://www.qnap.com/en/security-advisory/qsa-20-01)

## 37. CVE-2022-3236

- `InterpretationFailure`: Sophos identifies code injection, without shell grammar. Its same-CVE Java/Perl backdoors and shell commands establish `LanguageRuntimeExecution` and `OSCommandExecution`. [S1](https://www.sophos.com/en-us/security-advisories/sophos-sa-20220923-sfos-rce) [S2](https://www.sophos.com/en-us/blog/covert-channels)
- `SystemDataDisclosure`, `CredentialRecovery` and `StoredStateModification`: the attributed incident reads appliance files, captures passwords and modifies JAR, Perl and boot files. [S2](https://www.sophos.com/en-us/blog/covert-channels)
- `AdministrativeAuthority`: the modified Perl service retains root. These are documented post-compromise outcomes; launched ELF programs do not prove native hijacking, and the unused namespace helper does not prove sandbox escape. [S2](https://www.sophos.com/en-us/blog/covert-channels)

## 38. CVE-2020-2506

- `IdentityAuthorityFailure`: QNAP identifies improper access control in Helpdesk, without enough detail to distinguish a specific proof, object or operation check. [S1](https://www.qnap.com/en/security-advisory/qsa-20-08)
- `InformationDisclosure`: the vendor explicitly permits reading sensitive information, without identifying its class. [S1](https://www.qnap.com/en/security-advisory/qsa-20-08)
- `AuthorityBoundaryBreach`: the same CVE permits gaining privileges, but the level is unspecified; command execution belongs to separate CVE-2020-2507. [S1](https://www.qnap.com/en/security-advisory/qsa-20-08)

## 39. CVE-2023-29298

- `RequestInterpretationFailure` and `OperationPermissionBypass`: ColdFusion’s raw-URL IP filter misses an extra slash that servlet routing accepts, exposing protected administrative operations. [S1](https://www.rapid7.com/blog/post/2023/07/11/cve-2023-29298-adobe-coldfusion-access-control-bypass/)
- `AuthorityBoundaryBreach`: Rapid7 demonstrates entering the administrative access domain despite its localhost-only allow list; this does not create an authenticated administrator identity. [S1](https://www.rapid7.com/blog/post/2023/07/11/cve-2023-29298-adobe-coldfusion-access-control-bypass/)
- `InformationDisclosure`: the discoverer explicitly identifies possible sensitive-information exposure, without a supported data-class leaf; the illustrated password-file read and RCE require separate CVE-2023-26360. [S1](https://www.rapid7.com/blog/post/2023/07/11/cve-2023-29298-adobe-coldfusion-access-control-bypass/)

## 40. CVE-2026-64849

- `OutboundRequestRedirection` and `TenantNetworkBoundaryEscape`: MLflow follows unchecked redirects into otherwise blocked loopback/private-network endpoints, crossing its public-address restriction. [S1](https://github.com/mlflow/mlflow/security/advisories/GHSA-7gwp-5pfp-969j)
- `StateConsistencyFailure`: the advisory separately identifies DNS resolution during validation and connection, allowing the checked address to change before use. [S1](https://github.com/mlflow/mlflow/security/advisories/GHSA-7gwp-5pfp-969j)
- `SystemDataDisclosure` and `CredentialRecovery`: /test reflects internal responses; the advisory identifies metadata disclosure and conditional IAM-credential retrieval when a reachable IMDSv1 endpoint exposes credentials, not a tested cloud-account compromise. [S1](https://github.com/mlflow/mlflow/security/advisories/GHSA-7gwp-5pfp-969j)

## 41. CVE-2024-38475

- `ResourcePathEscape`: mod_rewrite treats a controllable substitution prefix as a filesystem path, exposing locations outside the intended URL/resource mapping. [S1](https://httpd.apache.org/security/vulnerabilities_24.html#CVE-2024-38475)
- `SystemDataDisclosure`: Apache explicitly attributes server-side source disclosure to this CVE in affected rewrite configurations. [S1](https://httpd.apache.org/security/vulnerabilities_24.html#CVE-2024-38475)
- `CodeExecution`: Apache also explicitly establishes conditional execution, without identifying one universal runtime; the neighboring Apache CVEs’ effects are excluded. [S1](https://httpd.apache.org/security/vulnerabilities_24.html#CVE-2024-38475)

## 42. CVE-2026-8452

- `NativeBoundsViolation`: Citrix’s CVE-specific row identifies a native memory overflow on appliances configured as a Gateway or AAA virtual server. [S1](https://support.citrix.com/external/article/CTX696604/)
- `ServiceDisruption`: the same row explicitly identifies denial of service, without establishing a particular termination or resource-exhaustion mode. [S1](https://support.citrix.com/external/article/CTX696604/)
- The SAML memory-overread CVE is separate. The exploit researcher’s uncertain CVE attribution is insufficient to add RCE, a write primitive or root authority to this case. [S2](https://labs.watchtowr.com/youre-back-in-the-room-citrix-netscaler-pre-auth-rce-cve-2026-8452/)

## 43. CVE-2025-27038

- `NativeLifetimeViolation`: Google identifies a use-after-free in Qualcomm’s Adreno user-land GPU library triggered through WebGL/glFenceSync. [S1](https://cloud.google.com/blog/topics/threat-intelligence/2025-zero-day-review/)
- `NativeProcessExecution`: the resulting exploit executes native code in Chrome’s GPU process. [S1](https://cloud.google.com/blog/topics/threat-intelligence/2025-zero-day-review/)
- `ExecutionSandboxEscape`: Google expressly discusses this CVE as a device-specific browser sandbox escape; renderer and kernel-driver CVEs elsewhere in the chain do not establish root or kernel execution here. [S1](https://cloud.google.com/blog/topics/threat-intelligence/2025-zero-day-review/)

## 44. CVE-2022-43939

- `OperationPermissionBypass`: Pentaho’s require.js allow rule makes otherwise administrator-only LDAP configuration/testing endpoints callable anonymously. [S1](https://research.aurainfosec.io/pentest/pentah0wnage/)
- `RequestInterpretationFailure`: authorization classifies the suffix as a public resource while routing still reaches the protected LDAP endpoint. [S1](https://research.aurainfosec.io/pentest/pentah0wnage/)
- `AdministrativeAuthority`: this grants the demonstrated application-administration operation, not OS root; the separate Thymeleaf-injection CVE-2022-43769 supplies RCE and is excluded. [S1](https://research.aurainfosec.io/pentest/pentah0wnage/)

## 45. CVE-2019-17558

- `ExecutableContentIntake`: Apache documents user-uploaded configsets carrying malicious Velocity templates that are rendered without the required trusted-upload restriction. [S1](https://solr.apache.org/security-news2.html)
- `LanguageRuntimeExecution`: the rendered template runs attacker-selected behavior inside Solr’s Java/Velocity runtime. [S2](https://github.com/jas502n/solr_rce)
- `OSCommandExecution`: the vendor-linked reproduction invokes an OS program; parameter-supplied templates additionally require their loader enabled or pre-existing Config API access. [S1](https://solr.apache.org/security-news2.html) [S2](https://github.com/jas502n/solr_rce)

## 46. CVE-2018-9206

- `ExecutableContentIntake` and `StoredStateModification`: the discoverer uploads a PHP file into server storage despite the intended non-executable upload-directory policy. [S1](https://www.vapidlabs.com/advisory.php?v=204)
- `LanguageRuntimeExecution`: affected deployments execute that accepted PHP content through the server runtime. [S1](https://www.vapidlabs.com/advisory.php?v=204)
- PHP execution is a deployment condition. The currently readable primary disclosure does not show an OS-process invocation, so that narrower capability is removed rather than inferred from generic PHP execution. [S1](https://www.vapidlabs.com/advisory.php?v=204)

## 47. CVE-2021-26855

- `RequestInterpretationFailure`, `OutboundRequestRedirection`, `DelegatedAuthorityAbuse` and `ServicePeerImpersonation`: attacker-controlled backend routing sends requests under Exchange’s own Kerberos machine identity. [S1](https://googleprojectzero.github.io/0days-in-the-wild/0day-RCAs/2021/CVE-2021-26855.html)
- `IdentityProofBypass`, `UserAccountImpersonation` and conditional `AdministrativeAuthority`: proxyLogon creates an ECP session from a supplied valid user SID without owner proof, with management roles when that SID has them. [S1](https://googleprojectzero.github.io/0days-in-the-wild/0day-RCAs/2021/CVE-2021-26855.html)
- `PrivateDataDisclosure` and `StoredStateModification`: Volexity demonstrates mailbox reads and documents arbitrary mailbox operations through this CVE; separate-CVE webshell writes and RCE are excluded. [S2](https://www.volexity.com/blog/2021/03/02/active-exploitation-of-microsoft-exchange-zero-day-vulnerabilities/)

## 48. CVE-2024-3400

- `ResourcePathEscape` and `StoredStateModification`: a crafted GlobalProtect session identifier selects a file location outside the intended session directory and creates an empty file. [S1](https://security.paloaltonetworks.com/CVE-2024-3400) [S2](https://www.paloaltonetworks.com/blog/2024/04/more-on-the-pan-os-cve/)
- `ShellSyntaxInjection` and `OSCommandExecution`: a scheduled job incorporates the attacker-selected filename into shell command syntax and executes its command. [S1](https://security.paloaltonetworks.com/CVE-2024-3400) [S2](https://www.paloaltonetworks.com/blog/2024/04/more-on-the-pan-os-cve/)
- `AdministrativeAuthority`: Palo Alto explicitly identifies root execution; successful empty-file creation alone does not establish that the later command stage ran. [S1](https://security.paloaltonetworks.com/CVE-2024-3400) [S2](https://www.paloaltonetworks.com/blog/2024/04/more-on-the-pan-os-cve/)

## 49. CVE-2021-41773

- `ResourcePathEscape`: Apache 2.4.49 normalizes encoded traversal incorrectly, selecting files outside Alias-like directories. [S1](https://httpd.apache.org/security/vulnerabilities_24.html#CVE-2021-41773)
- `SystemDataDisclosure`: Rapid7 demonstrates reading /etc/passwd when directory permissions allow access. [S2](https://www.rapid7.com/blog/post/ra-cve-2021-41773-analysis/)
- `OSCommandExecution`: with CGI also enabled, Rapid7 demonstrates interpreter-based commands as the daemon user; neither shell-construction injection nor root authority is established. [S1](https://httpd.apache.org/security/vulnerabilities_24.html#CVE-2021-41773) [S2](https://www.rapid7.com/blog/post/ra-cve-2021-41773-analysis/)

## 50. CVE-2019-19781

- `ResourcePathEscape` and `StoredStateModification`: unsanitized NSC_USER paths let bookmark creation write attacker-chosen XML outside its intended directory. [S1](https://www.mdsec.co.uk/2020/01/deep-dive-in-to-citrix-adc-remote-code-execution-cve-2019-19781/)
- `ServerCodeInterpretation` and `LanguageRuntimeExecution`: attacker bookmark fields become Template Toolkit instructions; MDSec demonstrates Perl eval through a template object. [S1](https://www.mdsec.co.uk/2020/01/deep-dive-in-to-citrix-adc-remote-code-execution-cve-2019-19781/)
- `ShellSyntaxInjection` and `OSCommandExecution`: its separate DATAFILE variant turns a pipe-prefixed filename into a command invocation; these labels concern that documented variant, not generic RCE. [S1](https://www.mdsec.co.uk/2020/01/deep-dive-in-to-citrix-adc-remote-code-execution-cve-2019-19781/)

## Label key

| ID | Plain-language meaning | Cases |
| --- | --- | ---: |
| `VulnerabilityMechanism` | Vulnerability mechanisms | 2 |
| `InterpretationFailure` | Keep supplied data separate from interpreted behavior | 3 |
| `QueryStructureInjection` | Data changes query structure | 3 |
| `ShellSyntaxInjection` | Data becomes shell syntax | 5 |
| `ServerCodeInterpretation` | Data becomes server-side code or expressions | 3 |
| `BrowserContentInjection` | Data becomes browser-active content | 2 |
| `UnsafeObjectRestoration` | Restored objects trigger attacker-selected behavior | 2 |
| `ExecutableContentIntake` | Accepted files acquire an executable role | 3 |
| `MessageControlInjection` | Data changes message control fields | 1 |
| `IdentityAuthorityFailure` | Bind actions to the correct identity and authority | 1 |
| `IdentityProofBypass` | Ordinary authentication accepts inadequate proof | 2 |
| `OperationPermissionBypass` | Actions or protected fields ignore permission | 3 |
| `BrowserIntentBypass` | Browser-carried authority lacks user intent | 1 |
| `DelegatedAuthorityAbuse` | Delegated authority exceeds the requester's rights | 1 |
| `ResourcePathEscape` | Resource paths escape their permitted scope | 7 |
| `NativeBoundsViolation` | Access extends outside a live object's bounds | 7 |
| `NativeLifetimeViolation` | Operations violate object lifetime | 4 |
| `NativeSizeArithmeticFailure` | Size arithmetic invalidates native access assumptions | 1 |
| `NativeTypeConfusion` | A value is used as the wrong native representation | 3 |
| `OutboundRequestRedirection` | The service follows an attacker-selected destination | 5 |
| `RequestInterpretationFailure` | Request interpretation or authority violates communication boundaries | 4 |
| `RandomnessNonceMisuse` | Randomness or uniqueness assumptions fail | 1 |
| `StateConsistencyFailure` | Protected actions use inconsistent or stale state | 1 |
| `CrossRequestStateMixing` | Application state crosses request or principal boundaries | 1 |
| `UntrustedComponentSelection` | Component selection trusts an attacker-controlled candidate | 2 |
| `MaintenanceSurfaceExposure` | Maintenance functionality is exposed to unintended callers | 1 |
| `UntrustedPolicyAdmission` | Untrusted configuration input becomes privileged policy | 1 |
| `InformationDisclosure` | Read protected information | 2 |
| `PrivateDataDisclosure` | Read private application data or communications | 2 |
| `SystemDataDisclosure` | Read system or runtime internals | 8 |
| `CredentialRecovery` | Recover authentication secrets | 6 |
| `CryptoSecretRecovery` | Recover cryptographic secrets | 1 |
| `ProtectedStateChange` | Change protected data or behavior | 4 |
| `StoredStateModification` | Alter protected stored data, files or configuration | 12 |
| `TrustedOutputSubstitution` | Substitute trusted content or outputs | 1 |
| `CodeExecution` | Execute attacker-chosen behavior | 3 |
| `NativeProcessExecution` | Run native code in a user-space process | 8 |
| `OSCommandExecution` | Run operating-system commands or programs | 21 |
| `LanguageRuntimeExecution` | Run code in a service-side language runtime | 12 |
| `BrowserOriginExecution` | Run browser code under a protected origin | 2 |
| `AuthorityBoundaryBreach` | Acquire authority or cross an isolation boundary | 2 |
| `UserAccountImpersonation` | Act as another non-administrative account | 2 |
| `AdministrativeAuthority` | Exercise administrative or system authority | 12 |
| `ExecutionSandboxEscape` | Escape an execution sandbox | 4 |
| `TenantNetworkBoundaryEscape` | Cross a tenant or protected network domain | 1 |
| `ServicePeerImpersonation` | Impersonate a trusted service or device | 2 |
| `ServiceDisruption` | Disrupt service or operational availability | 1 |
| `ProcessTermination` | Terminate a process or service | 3 |
| `NetworkCommunicationLoss` | Interrupt network communication | 1 |
