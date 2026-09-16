import jwt from "jsonwebtoken";
import express from "express";

const app = express();

app.get("/search", (req, res) => {
  res.send("<div>" + req.query.q + "</div>");
});

app.get("/page", (req) => {
  const el = { innerHTML: "" };
  el.innerHTML = String(req.query.html);
});

app.get("/go", (req, res) => {
  res.redirect(String(req.query.next));
});

app.get("/proxy", (req) => {
  return fetch(String(req.query.url));
});

app.post("/login", (req) => {
  const token = String(req.body.token);
  jwt.decode(token);
  jwt.verify(token, "secret", { algorithms: ["none"] });
});

app.post("/users", (req) => {
  const role = req.body.role;
  return role;
});

app.post("/run", (req) => {
  const { exec } = require("child_process");
  exec("echo " + req.query.cmd);
});

export function checkout(orderId: string) {
  // no transaction / idempotency
  return pay(orderId);
}

function pay(_orderId: string) {
  return true;
}
