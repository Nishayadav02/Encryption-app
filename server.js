const express = require("express");
const bodyParser = require("body-parser");
const cors = require("cors");
const path = require("path");
const encryptions = require("./backend");
const app = express();
const PORT = process.env.PORT || 8080;
// Middleware
app.use(cors());
app.use(bodyParser.json());
// Serve static frontend files

app.use(express.static(path.join(__dirname, "frontend")));
app.get("/", (req, res) => {
res.sendFile(path.join(__dirname, "frontend", "index.html"));
});
// Encryption API Route
app.post("/encrypt", (req, res) => {
const { text, type, shift, key, keyMatrix, a, b } = req.body;
if (!text) {
return res.status(400).json({ error: "Text is required" });
}
const encryptFn = encryptions[type];
if (typeof encryptFn !== "function") {
return res.status(400).json({ error: `Unsupported encryption type '${type}'` });
}
try {
let encryptedText;
switch (type) {
case "caesar":
if (isNaN(shift) || shift < 1) {
return res.status(400).json({ error: "Caesar Cipher requires a valid shift (≥1)" });
}
encryptedText = encryptFn(text, parseInt(shift));
break;
case "rot13":
encryptedText = encryptFn(text);
break;
case "railfence":
if (!key || isNaN(key) || key < 2) {
return res.status(400).json({ error: "Rail Fence Cipher requires a numeric key (≥2)" });
}
encryptedText = encryptFn(text, parseInt(key));
break;
case "columnar":
if (!key) {
return res.status(400).json({ error: "Columnar Transposition Cipher requires a key" });
}
encryptedText = encryptFn(text, key);
break;
case "hill":
if (!keyMatrix) {
return res.status(400).json({ error: "Hill Cipher requires a key matrix" });
}
const parsedMatrix = keyMatrix
.trim()
.split(";")
.map(row =>
row.split(",").map(num => {
if (isNaN(num)) throw new Error("Invalid matrix input");
return Number(num);
})
);
encryptedText = encryptFn(text, parsedMatrix);
break;
case "affine":
if (isNaN(a) || isNaN(b)) {
return res.status(400).json({ error: "Affine Cipher requires numeric 'a' and 'b' values" });
}
encryptedText = encryptFn(text, parseInt(a), parseInt(b));
break;
case "substitution":
if (!key || key.length !== 26 || new Set(key.toUpperCase()).size !== 26) {
return res.status(400).json({ error: "Substitution Cipher requires a 26-letter unique key" });
}
encryptedText = encryptFn(text, key.toUpperCase());
break;
default:
return res.status(400).json({ error: "Invalid encryption type" });
}
res.json({ encrypted: encryptedText });
} catch (error) {
res.status(500).json({ error: error.message || "Encryption failed" });
}
});
// Start server
app.listen(PORT, () => {
console.log(` Server running on http://localhost:${PORT}`);
});