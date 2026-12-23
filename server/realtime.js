const { Server } = require("socket.io");
const { sameSecret } = require("./security");

const MIN_GAP_MS = 500;

// Clients are only told that something changed. They fetch the data themselves,
// so the socket never carries alert content.
const attachRealtime = (httpServer, { config, service }) => {
  const io = new Server(httpServer, { cors: config.corsOrigin ? { origin: config.corsOrigin } : undefined });

  io.use((socket, next) => {
    if (!config.analystToken || sameSecret(socket.handshake.auth?.token, config.analystToken)) return next();
    return next(new Error("Sign in to continue"));
  });

  let timer = null;
  service.changes.on("change", () => {
    timer ??= setTimeout(() => {
      timer = null;
      io.emit("changed");
    }, MIN_GAP_MS);
  });
  return io;
};

module.exports = { attachRealtime };
