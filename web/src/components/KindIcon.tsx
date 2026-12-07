import { BoxIcon, CardIcon, IdentityIcon, KeyIcon, NoteIcon } from "./Icons";

/** The icon of an entry kind (an unknown kind of a later version: a box). */
export function KindIcon({ kind, className }: { kind: string; className?: string }) {
  const props = className === undefined ? {} : { className };
  switch (kind) {
    case "login":
      return <KeyIcon {...props} />;
    case "note":
      return <NoteIcon {...props} />;
    case "card":
      return <CardIcon {...props} />;
    case "identity":
      return <IdentityIcon {...props} />;
    default:
      return <BoxIcon {...props} />;
  }
}
