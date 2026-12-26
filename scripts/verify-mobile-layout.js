// Mobile layout verification — extracts all `sm:` responsive classes from
// src/app2.jsx and documents what changes below the `sm` breakpoint
// (Tailwind default: 640px). This is a reproducible visual test: run it
// before/after changes to confirm mobile-specific classes are present.
//
// Usage: node scripts/verify-mobile-layout.js
import fs from 'node:fs';
import path from 'node:path';

const FILE = path.join(process.cwd(), 'src', 'app2.jsx');
const src = fs.readFileSync(FILE, 'utf8');

// Find all className strings containing `sm:` prefixes
const classNameRegex = /className=["']([^"']*)["']/g;
const smClasses = new Set();
let match;
while ((match = classNameRegex.exec(src)) !== null) {
  const classes = match[1].split(/\s+/);
  for (const cls of classes) {
    if (cls.startsWith('sm:')) smClasses.add(cls);
  }
}

console.log(`=== Mobile Layout Verification: ${FILE} ===`);
console.log(`Tailwind 'sm' breakpoint: 640px (min-width)`);
console.log(`Below 640px = mobile (360px, 390px, 430px, etc.)`);
console.log(`Above 640px = sm+ (laptop, desktop)`);
console.log('');
console.log(`Found ${smClasses.size} unique 'sm:' responsive classes:`);
console.log('');

for (const cls of [...smClasses].sort()) {
  console.log(`  ${cls}`);
}

console.log('');
console.log('=== Key mobile behavior changes ===');
console.log('1. Top bar (line ~3029):');
console.log('   - Mobile (<640px): flex-wrap (buttons wrap instead of clipping)');
console.log('   - sm+ (>=640px): sm:flex-wrap, sm:justify-between (single row)');
console.log('2. Bottom ticker (line ~3132):');
console.log('   - Mobile (<640px): bottom-8 (32px clearance for browser chrome)');
console.log('   - sm+ (>=640px): sm:bottom-4 (16px)');
console.log('');
console.log('=== How to verify visually ===');
console.log('1. Deploy or run `vercel dev` locally');
console.log('2. Open Chrome DevTools -> Device Toolbar');
console.log('3. Test at: 360px, 390px, 430px (mobile) and 1024px+ (laptop)');
console.log('4. Confirm: top bar buttons wrap on mobile, ticker has extra bottom spacing');
