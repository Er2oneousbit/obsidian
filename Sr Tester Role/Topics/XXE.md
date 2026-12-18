## 🛡️ Interview Notes: What Is XXE?

### ❓ What Is XXE?
- **XML External Entity (XXE)** is a vulnerability that occurs when an XML parser processes **external entities** defined inside XML input.  
- It can allow attackers to:  
  - 📖 Read local files (e.g., `/etc/passwd`)  
  - 🌐 Perform SSRF (Server-Side Request Forgery)  
  - 🗺️ Enumerate internal systems  
  - 💀 In some cases, achieve **RCE** (e.g., via deserialization or file upload vectors)  

---

> 📚 **Protocol reference:** XML structure, DTDs, and the entity mechanism XXE abuses — [[Standards & Protocols/XML|XML]].

### 🧪 How to Detect and Exploit XXE
- Look for XML-based inputs:  
  - [[Standards & Protocols/SOAP|SOAP]] APIs, [[Standards & Protocols/SAML|SAML]] assertions (signed-XML SSO — a first-class XXE sink), SVG uploads, XML file uploads  

- Classic malicious DTD injection (defanged example):  
  ```xml
  &lt;!DOCTYPE foo [ &lt;!ENTITY xxe SYSTEM "file:///etc/passwd"&gt; ]&gt;  
  &lt;root&gt;&amp;xxe;&lt;/root&gt;

> [!note] **See also:** [[Class notes/HTB Academy/CPTS v2 (claude)/Web Attacks|Web Attacks]] — hands-on XXE payloads, verified per parser (Java vs libxml2), blind/OOB, XInclude, `expect://` RCE.
