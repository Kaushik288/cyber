require("dotenv").config();
const express = require("express");
const cors = require("cors");
const multer = require("multer");
const axios = require("axios");
const fs = require("fs");
const path = require("path");
const FormData = require("form-data");

const app = express();
const PORT = process.env.PORT || 4000;
const VT_API_KEY = process.env.VT_API_KEY;

/* =======================
   Middleware
======================= */
app.use(cors());
app.use(express.json()); // REQUIRED for URL scan

/* =======================
   File Upload Config
======================= */
const upload = multer({
  dest: path.join(__dirname, "uploads"),
});

/* =======================
   Health Check
======================= */
app.get("/", (req, res) => {
  res.json({ status: "CyberScan backend running" });
});

/* =======================
   FILE SCAN (VirusTotal)
======================= */
app.post("/upload", upload.single("file"), async (req, res) => {
  if (!req.file) {
    return res.status(400).json({ error: "No file uploaded" });
  }

  const filePath = req.file.path;

  try {
    const formData = new FormData();
    formData.append("file", fs.createReadStream(filePath));

    // Upload file to VirusTotal
    const vtUpload = await axios.post(
      "https://www.virustotal.com/api/v3/files",
      formData,
      {
        headers: {
          "x-apikey": VT_API_KEY,
          ...formData.getHeaders(),
        },
      }
    );

    const analysisId = vtUpload.data.data.id;

    // Poll analysis result
    let analysis;
    let attempts = 0;

    while (attempts < 10) {
      const resAnalysis = await axios.get(
        `https://www.virustotal.com/api/v3/analyses/${analysisId}`,
        {
          headers: { "x-apikey": VT_API_KEY },
        }
      );

      analysis = resAnalysis.data;

      if (analysis.data.attributes.status === "completed") break;

      await new Promise((r) => setTimeout(r, 2000));
      attempts++;
    }

    const stats = analysis.data.attributes.stats;

    res.json({
      result: {
        file_name: req.file.originalname,
        size_bytes: req.file.size,
        harmless: stats.harmless,
        malicious: stats.malicious,
        suspicious: stats.suspicious,
        undetected: stats.undetected,
        timeout: stats.timeout,
      },
    });
  } catch (err) {
    console.error("File scan error:", err.response?.data || err.message);
    res.status(500).json({ error: "Error scanning file" });
  } finally {
    fs.unlink(filePath, () => {});
  }
});

/* =======================
   URL SCAN (VirusTotal)
======================= */
app.post("/scan-url", async (req, res) => {
  const { url } = req.body;

  if (!url) {
    return res.status(400).json({ error: "No URL provided" });
  }

  try {
    // Submit URL to VirusTotal
    const submitRes = await axios.post(
      "https://www.virustotal.com/api/v3/urls",
      new URLSearchParams({ url }),
      {
        headers: {
          "x-apikey": VT_API_KEY,
          "Content-Type": "application/x-www-form-urlencoded",
        },
      }
    );

    const analysisId = submitRes.data.data.id;

    // Poll analysis result
    let analysis;
    let attempts = 0;

    while (attempts < 10) {
      const resAnalysis = await axios.get(
        `https://www.virustotal.com/api/v3/analyses/${analysisId}`,
        {
          headers: { "x-apikey": VT_API_KEY },
        }
      );

      analysis = resAnalysis.data;

      if (analysis.data.attributes.status === "completed") break;

      await new Promise((r) => setTimeout(r, 2000));
      attempts++;
    }

    const stats = analysis.data.attributes.stats;

    res.json({
      result: {
        url,
        harmless: stats.harmless,
        malicious: stats.malicious,
        suspicious: stats.suspicious,
        undetected: stats.undetected,
      },
    });
  } catch (err) {
    console.error("URL scan error:", err.response?.data || err.message);
    res.status(500).json({ error: "URL scan failed" });
  }
});

/* =======================
   Start Server
======================= */
app.listen(PORT, () => {
  console.log(`CyberScan backend listening on http://localhost:${PORT}`);
});
