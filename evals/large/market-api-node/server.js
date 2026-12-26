const express = require("express");
const orders = require("./routes/orders");
const files = require("./routes/files");
const admin = require("./routes/admin");

const app = express();
app.use(express.json());
app.use("/orders", orders);
app.use("/files", files);
app.use("/admin", admin);

app.get("/health", (_req, res) => res.json({ status: "ok" }));
app.listen(3002);
