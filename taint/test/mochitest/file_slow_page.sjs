"use strict";

const { setTimeout } = ChromeUtils.importESModule(
  "resource://gre/modules/Timer.sys.mjs"
);

// An XHTML page whose elements arrive in pieces. Its timer looks them up by a new
// class each time, which every element has, and keeps the list.
const PIECES = 20;
const CLASSES = Array.from({length: 200}, (_, i) => `fx${i}`);

function handleRequest(request, response) {
  response.processAsync();
  response.setHeader("Content-Type", "application/xhtml+xml", false);
  response.setHeader("Cache-Control", "no-cache", false);
  response.write(`<html xmlns="http://www.w3.org/1999/xhtml"><head><title>slow</title></head><body><script>
    var lists = [];
    var timer = setInterval(() => {
      const root = document.getElementById("root");
      if (root) {
        lists.push(root.getElementsByClassName(String.tainted("fx" + lists.length, "location.hash")));
      }
    }, 5);
    onload = () => clearInterval(timer);
  </script><div id="root">`);
  let left = PIECES;
  const next = () => {
    if (left === 0) {
      response.write("</div></body></html>");
      response.finish();
      return;
    }
    left--;
    response.write(`<p class="${CLASSES.join(" ")}">text</p>`.repeat(5));
    response.bodyOutputStream.flush();
    setTimeout(next, 30);
  };
  next();
}
