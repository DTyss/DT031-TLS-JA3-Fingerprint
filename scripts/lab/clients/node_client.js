// Client Node.js cho LAB (Node 16 -> 24).
// mode=default : https.get mặc định (agent:false -> không tái sử dụng phiên TLS)
// mode=custom  : cấu hình "lạ" (TLS 1.0-1.2, cipher cũ) -> client BẤT THƯỜNG
const https = require("https");
const mode = process.argv[2] || "default";
console.log(`LIB=OpenSSL ${process.versions.openssl} | NODE=${process.version}`);
const opts = { hostname: "localhost", port: 8443, path: "/", agent: false,
               rejectUnauthorized: false, timeout: 10000 };
if (mode === "custom") {
  Object.assign(opts, { minVersion: "TLSv1", maxVersion: "TLSv1.2",
                        ciphers: "AES256-SHA:AES128-SHA:DES-CBC3-SHA:@SECLEVEL=0" });
}
const req = https.get(opts, (res) => { res.resume(); res.on("end", () => process.exit(0)); });
req.on("error", (e) => { console.log("ERR=" + e.code); process.exit(0); });
req.on("timeout", () => { req.destroy(); });
