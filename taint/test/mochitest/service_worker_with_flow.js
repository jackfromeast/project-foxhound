let count = 0;
addEventListener("__taintreport", () => count++);
onmessage = ({ data, ports: [port] }) => {
  eval("/*" + data + "*/");
  port.postMessage(count);
};
