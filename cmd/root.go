// Copyright © 2018-2026 Ricardo Aravena <raravena80@gmail.com>
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cmd

import (
	"fmt"
	"os"

	"github.com/raravena80/gotestsshd/server"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var (
	cfgFile   string
	port      int
	failMode  string
	failAfter int
	Version   = "0.2.0"
)

// RootCmd Main root command
var RootCmd = &cobra.Command{
	Use:     "gotestsshd",
	Short:   "Mini SSH and SCP Server for Go integration tests",
	Long:    `gotestsshd is a lightweight embeddable SSH and SCP server for testing SSH clients in Go.`,
	Version: Version,
	Run: func(cmd *cobra.Command, args []string) {
		server.Sshd(viper.GetInt("gotestsshd.port"), failMode, int32(failAfter))
	},
}

// Execute starts the execution of the root command
func Execute() {
	if err := RootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func init() {
	cobra.OnInitialize(initConfig)
	RootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "config file (default is $HOME/.gotestsshd.yaml)")
	RootCmd.Flags().IntVarP(&port, "port", "p", 2224, "Port to bind server on")
	_ = viper.BindPFlag("gotestsshd.port", RootCmd.Flags().Lookup("port"))
	RootCmd.Flags().StringVar(&failMode, "fail-mode", "", "Failure mode: 'session', 'pipe', 'start', or 'none' (default)")
	RootCmd.Flags().IntVar(&failAfter, "fail-after", 0, "Number of connections to accept before failing (0 = fail immediately)")
}

func initConfig() {
	if cfgFile != "" {
		viper.SetConfigFile(cfgFile)
	} else {
		home, err := os.UserHomeDir()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		viper.AddConfigPath(home)
		viper.SetConfigName(".gotestsshd")
	}

	viper.AutomaticEnv()

	if err := viper.ReadInConfig(); err == nil {
		fmt.Fprintln(os.Stderr, "Using config file:", viper.ConfigFileUsed())
	}
}
