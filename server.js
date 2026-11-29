// Minimal demo API - INTENTIONALLY INSECURE, for scanning practice only.
const express = require("express");
const _ = require("lodash");
const jwt = require("jsonwebtoken");

const app = express();
app.use(express.json());

// Insecure: hard-coded secret and no algorithm restriction on verify
const SECRET = "hardcoded-secret";

app.post("/merge", (req, res) => {
  // Insecure: lodash.merge on user input -> prototype pollution (old lodash)
  const settings = _.merge({}, req.body);
  res.json(settings);
});

app.get("/me", (req, res) => {
  const token = req.headers.authorization || "";
  try {
    res.json(jwt.verify(token, SECRET));
  } catch (e) {
    res.status(401).send("invalid token");
  }
});

app.listen(3000, () => console.log("demo api on :3000"));
