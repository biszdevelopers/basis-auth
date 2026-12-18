import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { AccountCenter } from "./AccountCenter";
import "./styles.css";

const Page = window.location.pathname === "/account" ? AccountCenter : App;

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <Page />
  </StrictMode>,
);
