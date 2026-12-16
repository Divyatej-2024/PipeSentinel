import { io } from "socket.io-client";
import { API_BASE } from "./api";

export const connectSocket = () => API_BASE ? io(API_BASE, { transports: ["websocket", "polling"] }) : null;
