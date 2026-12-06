# Intelligence source trust policy

Register source ID, local version, upstream lineage group, review status and sharing policy through trusted configuration. The importing process selects the source ID out of band. The store rejects unknown and retired sources. A source label is routing context and provides no authentication by itself. Production adapters must authenticate providers and bind their transport identities to this configuration before calling the importer.

Provider confidence remains an attributed number. Local review and upstream lineage come from the configured operator and cannot be set by feed content or telemetry. Multiple feeds with the same declared lineage contribute one reviewed group. Independence can only be assessed against known lineage. No multiplication, calibration or compromise probability is produced.

Suspicious and benign assertions over the same evidence field can conflict. Both remain visible. Context-only assertions do not cast a suspicious or benign vote. Corroboration counts reviewed lineage groups supporting each position in that field. Historical and unverified assertions remain labeled. Nothing is automatically promoted to trusted intelligence.

Intelligence is tenant-local by default. A common feed can be imported into multiple tenant stores through separately authorized delivery. There is no implicit cross-tenant query or merged confidence. Export requires both the source and assertion to be shareable, and caller authorization still applies. STIX markings and extensions are rejected in this subset to avoid mishandling restrictions.
