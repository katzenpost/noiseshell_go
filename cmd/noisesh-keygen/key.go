package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/katzenpost/noiseshell_go/config"
	fpvisual "github.com/katzenpost/noiseshell_go/fingerprint"
	"github.com/katzenpost/noiseshell_go/keyfile"
)

func keyCommand() *cobra.Command {
	key := &cobra.Command{Use: "key", Short: "identity and host key files"}
	key.AddCommand(keyNewCommand(), keyPubCommand(), keyPasswdCommand(), keyFingerprintCommand())
	return key
}

// addKDFFlags registers --kdf-memory and --kdf-time and returns a reader.
func addKDFFlags(cmd *cobra.Command) func() keyfile.KDFParams {
	cmd.Flags().Uint32(flagKDFMemory, keyfile.DefaultArgon2MemoryKiB, "Argon2id memory in KiB")
	cmd.Flags().Uint32(flagKDFTime, keyfile.DefaultArgon2Time, "Argon2id passes")
	return func() keyfile.KDFParams {
		m, _ := cmd.Flags().GetUint32(flagKDFMemory)
		t, _ := cmd.Flags().GetUint32(flagKDFTime)
		return keyfile.KDFParams{Time: t, MemoryKiB: m, Threads: keyfile.DefaultArgon2Threads}
	}
}

func keyNewCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "new --kind kem|nike --scheme <hpqc name> [--out <file>]",
		Short: "generate a key pair for an hpqc KEM or NIKE scheme",
		Long: `new generates a key pair, encrypts the private half under a passphrase
(Argon2id + XChaCha20-Poly1305) and writes <file> plus <file>.pub in hpqc's
public key PEM format. Without --out the file is
~/.noisesh/keys/id_<scheme>.`,
		Args: cobra.NoArgs,
	}
	kdf := addKDFFlags(cmd)
	pass := addPassFlags(cmd, flagPassFile, flagPassFD, flagNoPass, "passphrase")
	cmd.Flags().String(flagKind, "", "key kind: "+keyfile.KindKEM+" or "+keyfile.KindNIKE)
	cmd.Flags().String(flagScheme, "", "hpqc scheme name (kem/schemes or nike/schemes)")
	cmd.Flags().String(flagOut, "", "private key file to write; the public key goes to <out>.pub")
	cmd.Flags().String(flagComment, "", "comment stored in the key file")
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		kind, _ := cmd.Flags().GetString(flagKind)
		scheme, _ := cmd.Flags().GetString(flagScheme)
		out, _ := cmd.Flags().GetString(flagOut)
		comment, _ := cmd.Flags().GetString(flagComment)
		if kind == "" || scheme == "" {
			return fmt.Errorf("--%s and --%s are required", flagKind, flagScheme)
		}
		if err := kdf().Validate(); err != nil {
			return err
		}
		k, err := keyfile.Generate(kind, scheme, nil)
		if err != nil {
			return err
		}
		k.Comment = comment
		if out == "" {
			if out, err = defaultKeyPath(k.Scheme); err != nil {
				return err
			}
		}
		// Refuse before prompting: a passphrase typed for a key that is
		// then not written is wasted, and the refusal reads like a hang.
		if err := refuseExisting(out, out+keyfile.PublicSuffix); err != nil {
			return err
		}
		p, err := pass().read(true, promptPassphrase)
		if err != nil {
			return err
		}
		f, err := keyfile.Encrypt(k, p, kdf(), nil)
		if err != nil {
			return err
		}
		if err := keyfile.Save(out, f); err != nil {
			return err
		}
		pubPath, err := keyfile.SavePublic(out, &f.Header)
		if err != nil {
			return err
		}
		w := cmd.OutOrStdout()
		fmt.Fprintf(w, "private key: %s\npublic key:  %s\nfingerprint: %s %s\n", out, pubPath, f.Fingerprint(), f.Scheme)
		return nil
	}
	return cmd
}

func defaultKeyPath(scheme string) (string, error) {
	data, err := config.Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(data, config.KeysDir, defaultKeyPrefix+strings.ToLower(scheme)), nil
}

func keyPubCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "pub <keyfile>",
		Short: "print the public key in hpqc PEM (no passphrase needed)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			f, err := keyfile.Load(args[0])
			if err != nil {
				return err
			}
			pub, err := f.PublicPEM()
			if err != nil {
				return err
			}
			_, err = cmd.OutOrStdout().Write(pub)
			return err
		},
	}
}

func keyFingerprintCommand() *cobra.Command {
	var visual bool
	cmd := &cobra.Command{
		Use:   "fingerprint <keyfile|pubfile> [--visual]",
		Short: "print a key's fingerprint, scheme and comment",
		Long: `fingerprint prints the key's fingerprint, scheme and comment on one line.
--visual adds the identicon and word phrase noisesh shows when it first
meets a host key, for comparing by eye or reading aloud.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			b, err := os.ReadFile(args[0])
			if err != nil {
				return err
			}
			var fp, scheme, line string
			if f, err := keyfile.Decode(b); err == nil {
				fp, scheme = f.Fingerprint(), f.Scheme
				line = fp + " " + scheme
				if f.Comment != "" {
					line += " " + f.Comment
				}
			} else {
				pubs, err := keyfile.ParsePublicPEMAnyKind(b)
				if err != nil {
					return err
				}
				pub := pubs[0]
				fp, scheme = keyfile.Fingerprint(pub.Scheme, pub.Public), pub.Scheme
				line = fp + " " + scheme
				if len(pubs) > 1 {
					// The fingerprint is the same either way; the kind is
					// not known from the file.
					line += " (" + keyfile.ErrAmbiguous.Error() + ")"
				}
			}
			return printFingerprint(cmd.OutOrStdout(), line, fp, scheme, visual)
		},
	}
	cmd.Flags().BoolVar(&visual, flagVisual, false, "also print the identicon and word phrase")
	return cmd
}

// printFingerprint writes line and, with visual, the identicon and words,
// in colour when w is a colour terminal.
func printFingerprint(w io.Writer, line, fp, scheme string, visual bool) error {
	if _, err := fmt.Fprintln(w, line); err != nil || !visual {
		return err
	}
	f, _ := w.(*os.File)
	art, err := fpvisual.Art(fp, fpvisual.UseColour(f))
	if err != nil {
		return err
	}
	words, err := fpvisual.Words(fp)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "%swords: %s\n", art, words)
	return err
}

func keyPasswdCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "passwd <keyfile>",
		Short: "change the passphrase (and KDF parameters) of a key file",
		Args:  cobra.ExactArgs(1),
	}
	kdf := addKDFFlags(cmd)
	oldPass := addPassFlags(cmd, flagPassFile, flagPassFD, flagNoPass, "current passphrase")
	newPass := addPassFlags(cmd, flagNewPassFile, flagNewPassFD, flagNewNoPass, "new passphrase")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := kdf().Validate(); err != nil {
			return err
		}
		path := args[0]
		f, err := keyfile.Load(path)
		if err != nil {
			return err
		}
		op, err := oldPass().read(false, promptOld)
		if err != nil {
			return err
		}
		k, err := keyfile.Decrypt(f, op)
		if err != nil {
			return err
		}
		np, err := newPass().read(true, promptNew)
		if err != nil {
			return err
		}
		nf, err := keyfile.Encrypt(k, np, kdf(), nil)
		if err != nil {
			return err
		}
		// Write beside, then rename over the old file so a crash leaves
		// one valid file.
		tmp := path + ".tmp"
		if err := keyfile.Save(tmp, nf); err != nil {
			return err
		}
		if err := os.Rename(tmp, path); err != nil {
			os.Remove(tmp)
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "passphrase changed: %s\n", path)
		return nil
	}
	return cmd
}

// refuseExisting reports the first of paths that already exists, as an
// error wrapping fs.ErrExist.
func refuseExisting(paths ...string) error {
	for _, p := range paths {
		if _, err := os.Lstat(p); err == nil {
			return &fs.PathError{Op: "key new", Path: p, Err: fs.ErrExist}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}
