import fs from "fs";
import { IncomingForm } from "formidable";
import { Resend } from "resend";

export const config = {
  api: {
    bodyParser: false,
  },
};

const resend = new Resend(process.env.RESEND_API_KEY);

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Metodo non consentito" });
  }

  const form = new IncomingForm({
    maxFileSize: 10 * 1024 * 1024, // 10 MB
    keepExtensions: true,
  });

  try {
    const [fields, files] = await new Promise((resolve, reject) => {
      form.parse(req, (err, f, fl) => {
        if (err) return reject(err);
        resolve([f, fl]);
      });
    });

    const getVal = (val) => (Array.isArray(val) ? val.join(", ") : val || "");

    // Honeypot antispam
    if (getVal(fields._honey)) {
      return res.status(200).json({ ok: true });
    }

    // Verifica Cloudflare Turnstile (attiva solo se imposti TURNSTILE_SECRET_KEY su Vercel)
    if (process.env.TURNSTILE_SECRET_KEY) {
      const token = getVal(fields["cf-turnstile-response"]);
      const verifyRes = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          secret: process.env.TURNSTILE_SECRET_KEY,
          response: token,
        }),
      });
      const verifyData = await verifyRes.json();
      if (!verifyData.success) {
        return res.status(400).json({ error: "Verifica antispam non riuscita. Riprova." });
      }
    }

    // Costruisce il riepilogo HTML pulito di tutti i campi inviati
    let rowsHtml = "";
    for (const [key, rawVal] of Object.entries(fields)) {
      if (key.startsWith("_") || key === "cf-turnstile-response") continue;
      const val = String(getVal(rawVal))
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/\n/g, "<br>");
      rowsHtml += `
        <tr>
          <td style="padding:8px 12px;border:1px solid #e2e8f0;background:#f8fafc;font-weight:bold;color:#163C47;vertical-align:top;">${key}</td>
          <td style="padding:8px 12px;border:1px solid #e2e8f0;color:#1e293b;">${val}</td>
        </tr>`;
    }

    // Gestisce l'eventuale file allegato
    const attachments = [];
    const uploaded = files.Allegato || files.allegato;
    if (uploaded) {
      const fileObj = Array.isArray(uploaded) ? uploaded[0] : uploaded;
      if (fileObj && fileObj.size > 0) {
        attachments.push({
          filename: fileObj.originalFilename || "allegato",
          content: fs.readFileSync(fileObj.filepath),
        });
      }
    }

    const emailCliente = getVal(fields.Email || fields.email);

    const { error } = await resend.emails.send({
      from: process.env.RESEND_FROM || "CasaSmartLab <onboarding@resend.dev>",
      to: [process.env.DEST_EMAIL],
      replyTo: emailCliente || undefined,
      subject: "Nuova richiesta di consulenza - CasaSmartLab.it",
      html: `
        <div style="font-family:sans-serif;max-width:640px;">
          <h2 style="color:#163C47;margin-bottom:12px;">Nuova richiesta di consulenza</h2>
          <table style="border-collapse:collapse;width:100%;font-size:14px;">${rowsHtml}</table>
        </div>
      `,
      attachments,
    });

    if (error) {
      return res.status(500).json({ error: error.message || "Errore durante l'invio email." });
    }

    return res.status(200).json({ ok: true });
  } catch (err) {
    return res.status(500).json({ error: "Errore server: " + err.message });
  }
}
