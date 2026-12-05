# Evidence witness retry recovery

The witness accepts a signed checkpoint only when its tenant, source key, audit chain and signature validate. It binds each stored receipt to the digest of the previous receipt retained by the caller outside the witness database.

A transport failure can occur after the witness commits but before the caller receives the signed receipt. Retrying the exact same checkpoint with the same predecessor digest now returns the original stored receipt instead of creating a duplicate or falsely reporting a stale pin.

A delayed retry remains recoverable after a later checkpoint has been accepted, but only when the requested sequence, audit head, checkpoint digest, source signer, witness signer and original predecessor pin match the already stored receipt. A different checkpoint at the same sequence is rejected.

This is not a substitute for independently retaining the latest receipt digest and public trust keys. Key rotation and historical key archival remain separate backlog items.
