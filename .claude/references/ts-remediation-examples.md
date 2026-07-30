TypeScript Remediation Patterns Reference

Consult these secure coding patterns when proposing code fixes.

---

## 1. Input Validation (Zod Schema Validation)
Vulnerable (Unvalidated Input):
app.post('/api/user', (req, res) => {
  const user = req.body; // Unsafe 'any' type cast at runtime
  db.save(user);
});

Remediated (Runtime Type Guard with Zod):
import { z } from 'zod';

const UserSchema = z.object({
  username: z.string().min(3).max(30),
  email: z.string().email(),
  age: z.number().int().positive()
});

app.post('/api/user', (req, res) => {
  const parseResult = UserSchema.safeParse(req.body);
  if (!parseResult.success) {
    return res.status(400).json({ errors: parseResult.error.flatten() });
  }
  db.save(parseResult.data);
});


## 2. ReDoS Protection & Safe Regex
Vulnerable 
(Catastrophic Backtracking):
const EMAIL_REGEX = /^([a-zA-Z0-9]+)*@domain\.com$/;

Remediated
import validator from 'validator';

if (!validator.isEmail(inputEmail)) {
  throw new Error('Invalid email address format');
}


## 3. SQL Injection (Prisma & Raw Queries)
Vulnerable 
const result = await prisma.$queryRawUnsafe(
  `SELECT * FROM User WHERE email = '${userEmail}'`
);

Remediated
const result = await prisma.$queryRaw`
  SELECT * FROM User WHERE email = ${userEmail}
`;

## 4. XSS Neutralization (React DOMPurify)
Vulnerable 
<div dangerouslySetInnerHTML={{ __html: userBio }} />

Remediated
import DOMPurify from 'dompurify';
<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(userBio) }} />

## 5. Command Execution Safety
Vulnerable 
import { exec } from 'child_process';
exec(`convert ${filename}.jpg output.jpg`);

Remediated
import { execFile } from 'child_process';
execFile('convert', [`${filename}.jpg`, 'output.jpg'], (error, stdout, stderr) => {
});

## 6. IDOR / Broken Object-Level Authorization Fix
Vulnerable (Direct DB lookup without ownership check)
app.get('/api/documents/:id', requireAuth, async (req, res) => {
  // Attacker can view ANY document just by changing :id in the URL
  const doc = await db.document.findUnique({ where: { id: req.params.id } });
  res.json(doc);
});

Remediated
app.get('/api/documents/:id', requireAuth, async (req, res) => {
  const doc = await db.document.findFirst({
    where: { 
      id: req.params.id,
      userId: req.user.id // Scope query strictly to authenticated user
    }
  });

  if (!doc) {
    return res.status(404).json({ error: 'Document not found or access denied' });
  }

  res.json(doc);
});

## 7. SSRF Neutralization (Server-Side Request Forgery)
Vulnerable (Fetching arbitrary user-supplied URLs)
import axios from 'axios';

app.post('/api/fetch-avatar', async (req, res) => {
  // Attacker inputs '[http://169.254.169.254/latest/meta-data/](http://169.254.169.254/latest/meta-data/)' to steal AWS credentials
  const response = await axios.get(req.body.imageUrl);
  res.send(response.data);
});

Remediated
import axios from 'axios';
import { URL } from 'url';

const ALLOWED_DOMAINS = ['cdn.example.com', 'images.unsplash.com'];

app.post('/api/fetch-avatar', async (req, res) => {
  try {
    const parsedUrl = new URL(req.body.imageUrl);

    // 1. Domain allowlist check
    if (!ALLOWED_DOMAINS.includes(parsedUrl.hostname)) {
      return res.status(400).json({ error: 'Domain not allowed' });
    }

    // 2. Reject non-HTTP/HTTPS protocols (e.g., file://, gopher://)
    if (!['http:', 'https:'].includes(parsedUrl.protocol)) {
      return res.status(400).json({ error: 'Invalid protocol' });
    }

    const response = await axios.get(parsedUrl.href, { timeout: 3000 });
    res.send(response.data);
  } catch {
    res.status(400).json({ error: 'Invalid URL provided' });
  }
});

## 8. Safe File Upload & Path Traversal Prevention
Vulnerable (Saving file using unparsed original filename)
import fs from 'fs';
import path from 'path';

app.post('/api/upload', (req, res) => {
  // Attacker sets filename to '../../etc/cron.d/malicious'
  const filePath = path.join(__dirname, 'uploads', req.body.filename);
  fs.writeFileSync(filePath, req.body.data);
});

Remediated
import fs from 'fs';
import path from 'path';
import { randomUUID } from 'crypto';

const UPLOAD_DIR = path.join(__dirname, 'uploads');

app.post('/api/upload', (req, res) => {
  const fileExtension = path.extname(req.body.filename).toLowerCase();
  
  // Allowlist extension check
  if (!['.png', '.jpg', '.jpeg', '.pdf'].includes(fileExtension)) {
    return res.status(400).json({ error: 'Invalid file type' });
  }

  // Generate completely random filename to eliminate path traversal
  const safeFilename = `${randomUUID()}${fileExtension}`;
  const safePath = path.join(UPLOAD_DIR, safeFilename);

  fs.writeFileSync(safePath, req.body.data);
  res.json({ success: true, fileId: safeFilename });
});

## 9. Endpoint Rate Limiting (Anti-DoS / Brute-Force)
Vulnerable (Unthrottled Authentication / Sensitive Route)
app.post('/api/login', async (req, res) => {
  // Open to unlimited automated credential stuffing attempts
  const user = await authenticate(req.body.email, req.body.password);
  res.json(user);
});

Remediated
import rateLimit from 'express-rate-limit';

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes window
  max: 5, // Limit each IP to 5 requests per window
  message: { error: 'Too many login attempts. Please try again after 15 minutes.' },
  standardHeaders: true,
  legacyHeaders: false,
});

// Apply limiter directly to sensitive route
app.post('/api/login', loginLimiter, async (req, res) => {
  const user = await authenticate(req.body.email, req.body.password);
  res.json(user);
});


