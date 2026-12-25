const fs = require("fs");
const path = require("path");
exports.readDoc = (name) => fs.readFileSync(path.join(__dirname, "docs", name), "utf8");
