const express = require("express");
const fs = require("fs");
const path = require("path");
const childProcess = require("child_process");
const { exec } = require("child_process");

const app = express();
const db = require("./db");

app.get("/products", (req, res) => {
  // ruleid: node-request-to-sink
  db.query("SELECT * FROM products WHERE name = '" + req.query.name + "'", (err, rows) => res.json(rows));
});

app.get("/products/safe", (req, res) => {
  // ok: node-request-to-sink
  db.query("SELECT * FROM products WHERE name = ?", [req.query.name], (err, rows) => res.json(rows));
});

app.get("/files", (req, res) => {
  // ruleid: node-request-to-sink
  res.sendFile(path.join(__dirname, "uploads", req.query.name));
});

app.get("/files/raw", (req, res) => {
  // ruleid: node-request-to-sink
  fs.readFile(req.params.file, (err, data) => res.send(data));
});

app.get("/login/done", (req, res) => {
  // ruleid: node-request-to-sink
  res.redirect(req.query.next);
});

app.get("/home", (req, res) => {
  // ok: node-request-to-sink
  res.redirect("/dashboard");
});

app.post("/ping", (req, res) => {
  // ruleid: node-request-to-sink
  childProcess.exec("ping -c 1 " + req.body.host, (err, out) => res.send(out));
});

app.get("/disk", (req, res) => {
  // ok: node-request-to-sink
  exec("df -h /", (err, out) => res.send(out));
});

app.get("/page", (req, res) => {
  const page = parseInt(req.query.page, 10);
  // ok: node-request-to-sink
  db.query("SELECT * FROM products LIMIT 20 OFFSET " + page * 20, (err, rows) => res.json(rows));
});

app.post("/calc", (req, res) => {
  // ruleid: node-request-to-sink
  res.json({ result: eval(req.body.expression) });
});
