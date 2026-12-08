package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/pelletier/go-toml/v2"
	"github.com/spf13/cobra"

	"github.com/katzenpost/noiseshell_go/internal/config"
	"github.com/katzenpost/noiseshell_go/internal/keyfile"
	"github.com/katzenpost/noiseshell_go/internal/protocol"
)

func protocolCommand() *cobra.Command {
	p := &cobra.Command{Use: "protocol", Short: "protocol instance files"}
	p.AddCommand(protocolShowCommand(), protocolImportCommand(), protocolNewCommand())
	return p
}

func protocolShowCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "show <file.toml>",
		Short: "print a protocol file's canonical Noise string",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			fh, err := os.Open(args[0])
			if err != nil {
				return err
			}
			defer fh.Close()
			p, err := config.DecodeProtocol(fh)
			if err != nil {
				return err
			}
			s, err := p.Protocol.String()
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), s)
			return err
		},
	}
}

// addOutFlags registers --name and --out shared by import and new.
func addOutFlags(cmd *cobra.Command) {
	cmd.Flags().String(flagName, defaultProtocolName, "the protocol's name field, used by [[host]] and [[listener]] entries")
	cmd.Flags().String(flagOut, "", "file to write; default $XDG_CONFIG_HOME/noisesh/protocols/<name>.toml")
}

func writeProtocol(cmd *cobra.Command, in protocol.Instance) error {
	out, _ := cmd.Flags().GetString(flagOut)
	if out == "" {
		dir, err := config.ConfigDir()
		if err != nil {
			return err
		}
		out = filepath.Join(dir, config.ProtocolsDir, in.Name+protocolFileSuffix)
	}
	s, err := in.String()
	if err != nil {
		return err
	}
	b, err := toml.Marshal(config.ProtocolFile{Protocol: in})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(out), keyfile.DirMode); err != nil {
		return err
	}
	fh, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, keyfile.PublicFileMode)
	if err != nil {
		return err
	}
	if _, err := fh.Write(b); err != nil {
		fh.Close()
		return err
	}
	if err := fh.Close(); err != nil {
		return err
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s\n%s\n", out, s)
	return err
}

func protocolImportCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "import <Noise_..._string> [--name <name>] [--out <file.toml>]",
		Short: "write a protocol file from a canonical Noise string",
		Args:  cobra.ExactArgs(1),
	}
	addOutFlags(cmd)
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		name, _ := cmd.Flags().GetString(flagName)
		in, err := protocol.Parse(name, args[0])
		if err != nil {
			return err
		}
		return writeProtocol(cmd, in)
	}
	return cmd
}

func protocolNewCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "new --kind pqnoise|noise (--kem <name> | --nike <name>) [--cipher] [--hash] [--name] [--out]",
		Short: "write a protocol file from kind, scheme, cipher and hash",
		Args:  cobra.NoArgs,
	}
	addOutFlags(cmd)
	cmd.Flags().String(flagKind, "", protocol.KindPQNoise+" (KEM, pattern "+protocol.DefaultPQPattern+") or "+protocol.KindNoise+" (NIKE, pattern "+protocol.DefaultClassicalPattern+")")
	cmd.Flags().String(flagKEM, "", "hpqc KEM scheme name, for kind "+protocol.KindPQNoise)
	cmd.Flags().String(flagNIKE, "", "hpqc NIKE scheme name, for kind "+protocol.KindNoise)
	cmd.Flags().String(flagCipher, protocol.CipherChaChaPoly, "Noise cipher: "+protocol.CipherChaChaPoly+" or "+protocol.CipherAESGCM)
	cmd.Flags().String(flagHash, protocol.HashBLAKE2b, "Noise hash: "+protocol.HashBLAKE2b+", "+protocol.HashBLAKE2s+", "+protocol.HashSHA256+" or "+protocol.HashSHA512)
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		in := protocol.Instance{}
		in.Name, _ = cmd.Flags().GetString(flagName)
		in.Kind, _ = cmd.Flags().GetString(flagKind)
		in.KEM, _ = cmd.Flags().GetString(flagKEM)
		in.NIKE, _ = cmd.Flags().GetString(flagNIKE)
		in.Cipher, _ = cmd.Flags().GetString(flagCipher)
		in.Hash, _ = cmd.Flags().GetString(flagHash)
		if err := in.Validate(); err != nil {
			return err
		}
		return writeProtocol(cmd, in)
	}
	return cmd
}
