/** Starts a server on a free port of this machine that does not keep the process alive, and gives the port. */
export async function listen(server) {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  server.unref();
  return server.address().port;
}
