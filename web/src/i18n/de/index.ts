import type { en } from "../en";
import type { Translation } from "../types";
import { app } from "./app";
import { auth } from "./auth";
import { common } from "./common";
import { entries } from "./entries";
import { fields } from "./fields";
import { io } from "./io";
import { passkey } from "./passkey";
import { rekey } from "./rekey";
import { security } from "./security";
import { server } from "./server";
import { vault } from "./vault";

/** German (Swiss spelling: "ss", never "ß"). */
export const de: Translation<typeof en> = { ...common, ...app, ...auth, ...vault, ...entries, ...fields, ...io, ...security, ...passkey, ...rekey, ...server };
