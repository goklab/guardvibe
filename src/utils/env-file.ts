import { basename } from "path";

/** True for dotenv files such as `.env`, `.env.local`, `.env.production`. */
export function isEnvFile(filePath: string): boolean {
  const name = basename(filePath);
  return name === ".env" || name.startsWith(".env.");
}
