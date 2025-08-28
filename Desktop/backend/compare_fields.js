const fs = require('fs');

// Read the DDL file and extract COMMENT fields
const ddlContent = fs.readFileSync('scripts/clickhouse/ddl_edr_ocsf.sql', 'utf8');
const commentFields = [];
const commentRegex = /COMMENT\s+'([^']+)'/g;
let match;
while ((match = commentRegex.exec(ddlContent)) !== null) {
  commentFields.push(match[1]);
}

// Read the normalizer file and extract target mappings
const normalizerContent = fs.readFileSync('src/common/normalizer.hybrid.ts', 'utf8');
const mappedFields = [];
const mappingRegex = /\["[^"]+",\s*"([^"]+)"\]/g;
let normMatch;
while ((normMatch = mappingRegex.exec(normalizerContent)) !== null) {
  mappedFields.push(normMatch[1]);
}

// Find unique fields
const uniqueDDLFields = [...new Set(commentFields)].sort();
const uniqueMappedFields = [...new Set(mappedFields)].sort();

console.log('=== DDL COMMENT FIELDS ===');
console.log('Total:', uniqueDDLFields.length);
uniqueDDLFields.forEach(field => console.log('-', field));

console.log('\n=== NORMALIZER TARGET FIELDS ===');
console.log('Total:', uniqueMappedFields.length);
uniqueMappedFields.forEach(field => console.log('-', field));

console.log('\n=== MISSING FROM NORMALIZER ===');
const missingInNormalizer = uniqueDDLFields.filter(field => !uniqueMappedFields.includes(field));
console.log('Count:', missingInNormalizer.length);
missingInNormalizer.forEach(field => console.log('-', field));

console.log('\n=== IN NORMALIZER BUT NOT IN DDL ===');
const extraInNormalizer = uniqueMappedFields.filter(field => !uniqueDDLFields.includes(field));
console.log('Count:', extraInNormalizer.length);
extraInNormalizer.forEach(field => console.log('-', field));
