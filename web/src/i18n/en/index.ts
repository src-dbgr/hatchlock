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

/** The parts of the catalog; their keys must not overlap (checked by a test). */
export const enParts = { common, app, auth, vault, entries, fields, io, security, passkey, rekey, server };

/** English: the source catalog. */
export const en = { ...common, ...app, ...auth, ...vault, ...entries, ...fields, ...io, ...security, ...passkey, ...rekey, ...server };
