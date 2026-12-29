// Creates the first administrator from ADMIN_EMAIL and ADMIN_PASSWORD. Safe to run repeatedly.
import bcrypt from "bcrypt";
import { pool } from "../config/db.js";
import { validatePasswordStrength } from "../utils/passwordPolicy.js";

const email = (process.env.ADMIN_EMAIL || "").trim().toLowerCase();
const password = process.env.ADMIN_PASSWORD || "";

try {
  if (!email || !password) {
    console.log("ADMIN_EMAIL / ADMIN_PASSWORD not set; skipping admin creation.");
  } else {
    const [rows] = await pool.execute("SELECT id FROM users WHERE is_admin = 1 LIMIT 1");
    if (rows.length) {
      console.log("An admin already exists; nothing to do.");
    } else {
      const check = validatePasswordStrength(password);
      if (!check.valid) throw new Error(check.message);
      await pool.execute(
        `INSERT INTO users (name, email, password_hash, is_active, is_admin, must_change_password)
         VALUES ('HEMO Admin', ?, ?, 1, 1, 1)`,
        [email, await bcrypt.hash(password, 12)]
      );
      console.log("Admin account created.");
    }
  }
} finally {
  await pool.end();
}
