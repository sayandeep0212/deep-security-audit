const express = require("express");
const { readDoc } = require("./files");
const { charge } = require("./pay");
const app = express();
app.use(express.json());

app.get("/docs", (req, res) => res.send(readDoc(req.query.name)));
app.post("/checkout", async (req, res) => {
  const { itemId, price, qty } = req.body;
  res.json(await charge(itemId, price * qty));
});
app.listen(3000);
