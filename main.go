package main

import (
    "crypto/ecdsa"
    "fmt"
    "math/big"
    "runtime"
    "sync/atomic"

    stdlog "log" // standardowa biblioteka Go
    ipfslog "github.com/ipfs/go-log" // logowanie dla tss-lib

    "github.com/bnb-chain/tss-lib/v2/common"
    "github.com/bnb-chain/tss-lib/v2/crypto"
    "github.com/bnb-chain/tss-lib/v2/ecdsa/keygen"
    "github.com/bnb-chain/tss-lib/v2/ecdsa/resharing"
    "github.com/bnb-chain/tss-lib/v2/ecdsa/signing"
    "github.com/bnb-chain/tss-lib/v2/test"
    "github.com/bnb-chain/tss-lib/v2/tss"
)

const (
    testParticipants = test.TestParticipants
    testThreshold    = test.TestThreshold
)

func setUp(level string) {
    if err := ipfslog.SetLogLevel("tss-lib", level); err != nil {
        panic(err)
    }
}

func main() {
    setUp("info")

    threshold, newThreshold := testThreshold, testThreshold

    // PHASE: load keygen fixtures
    firstPartyIdx, extraParties := 1, 1
    oldKeys, oldPIDs, err := keygen.LoadKeygenTestFixtures(testThreshold+1+extraParties+firstPartyIdx, firstPartyIdx)
    if err != nil {
        panic(err)
    }

    // PHASE: resharing
    oldP2PCtx := tss.NewPeerContext(oldPIDs)
    fixtures, _, err := keygen.LoadKeygenTestFixtures(testParticipants)
    if err != nil {
        common.Logger.Info("No test fixtures were found, safe primes will be generated from scratch...")
    }
    newPIDs := tss.GenerateTestPartyIDs(testParticipants)
    newP2PCtx := tss.NewPeerContext(newPIDs)
    newPCount := len(newPIDs)

    oldCommittee := make([]*resharing.LocalParty, 0, len(oldPIDs))
    newCommittee := make([]*resharing.LocalParty, 0, newPCount)
    bothCommitteesPax := len(oldCommittee) + len(newCommittee)

    errCh := make(chan *tss.Error, bothCommitteesPax)
    outCh := make(chan tss.Message, bothCommitteesPax)
    endCh := make(chan *keygen.LocalPartySaveData, bothCommitteesPax)

    updater := test.SharedPartyUpdater

    // init old parties
    for j, pID := range oldPIDs {
        params := tss.NewReSharingParameters(tss.S256(), oldP2PCtx, newP2PCtx, pID,
            testParticipants, threshold, newPCount, newThreshold)
        P := resharing.NewLocalParty(params, oldKeys[j], outCh, endCh).(*resharing.LocalParty)
        oldCommittee = append(oldCommittee, P)
    }
    // init new parties
    for j, pID := range newPIDs {
        params := tss.NewReSharingParameters(tss.S256(), oldP2PCtx, newP2PCtx, pID,
            testParticipants, threshold, newPCount, newThreshold)
        params.SetNoProofMod()
        params.SetNoProofFac()
        save := keygen.NewLocalPartySaveData(newPCount)
        if j < len(fixtures) && len(newPIDs) <= len(fixtures) {
            save.LocalPreParams = fixtures[j].LocalPreParams
        }
        P := resharing.NewLocalParty(params, save, outCh, endCh).(*resharing.LocalParty)
        newCommittee = append(newCommittee, P)
    }

    // start new parties
    for _, P := range newCommittee {
        go func(P *resharing.LocalParty) {
            if err := P.Start(); err != nil {
                errCh <- err
            }
        }(P)
    }
    // start old parties
    for _, P := range oldCommittee {
        go func(P *resharing.LocalParty) {
            if err := P.Start(); err != nil {
                errCh <- err
            }
        }(P)
    }

    newKeys := make([]keygen.LocalPartySaveData, len(newCommittee))
    endedOldCommittee := 0
    var reSharingEnded int32

    for {
        fmt.Printf("ACTIVE GOROUTINES: %d\n", runtime.NumGoroutine())
        select {
        case err := <-errCh:
            common.Logger.Errorf("Error: %s", err)
            panic(err)

        case msg := <-outCh:
            dest := msg.GetTo()
            if dest == nil {
                panic("did not expect a msg with nil destination during resharing")
            }
            if msg.IsToOldCommittee() || msg.IsToOldAndNewCommittees() {
                for _, destP := range dest[:len(oldCommittee)] {
                    go updater(oldCommittee[destP.Index], msg, errCh)
                }
            }
            if !msg.IsToOldCommittee() || msg.IsToOldAndNewCommittees() {
                for _, destP := range dest {
                    go updater(newCommittee[destP.Index], msg, errCh)
                }
            }

        case save := <-endCh:
            if save.Xi != nil {
                index, err := save.OriginalIndex()
                if err != nil {
                    panic(err)
                }
                newKeys[index] = *save
            } else {
                endedOldCommittee++
            }
            atomic.AddInt32(&reSharingEnded, 1)
            stdlog.Println("TODO old:", len(oldCommittee), "new:", len(newCommittee), "finished:", reSharingEnded)
            if atomic.LoadInt32(&reSharingEnded) == int32(len(oldCommittee)+len(newCommittee)) {
                if len(oldCommittee) != endedOldCommittee {
                    panic("resharing ended but old committee count mismatch")
                }
                stdlog.Printf("Resharing done. Reshared %d participants", reSharingEnded)

                // xj tests
                for j, key := range newKeys {
                    xj := key.Xi
                    gXj := crypto.ScalarBaseMult(tss.S256(), xj)
                    BigXj := key.BigXj[j]
                    if !BigXj.Equals(gXj) {
                        panic("BigXj != g^xj")
                    }
                }
                goto signing
            }
        }
    }

signing:
    // PHASE: signing
    signKeys, signPIDs := newKeys, newPIDs
    signP2pCtx := tss.NewPeerContext(signPIDs)
    signParties := make([]*signing.LocalParty, 0, len(signPIDs))

    signErrCh := make(chan *tss.Error, len(signPIDs))
    signOutCh := make(chan tss.Message, len(signPIDs))
    signEndCh := make(chan *common.SignatureData, len(signPIDs))

    for j, signPID := range signPIDs {
        params := tss.NewParameters(tss.S256(), signP2pCtx, signPID, len(signPIDs), newThreshold)
        P := signing.NewLocalParty(big.NewInt(42), params, signKeys[j], signOutCh, signEndCh).(*signing.LocalParty)
        signParties = append(signParties, P)
        go func(P *signing.LocalParty) {
            if err := P.Start(); err != nil {
                signErrCh <- err
            }
        }(P)
    }

    var signEnded int32
    for {
        fmt.Printf("ACTIVE GOROUTINES: %d\n", runtime.NumGoroutine())
        select {
        case err := <-signErrCh:
            common.Logger.Errorf("Error: %s", err)
            panic(err)

        case msg := <-signOutCh:
            dest := msg.GetTo()
            if dest == nil {
                for _, P := range signParties {
                    if P.PartyID().Index == msg.GetFrom().Index {
                        continue
                    }
                    go updater(P, msg, signErrCh)
                }
            } else {
                if dest[0].Index == msg.GetFrom().Index {
                    panic(fmt.Sprintf("party %d tried to send a message to itself", dest[0].Index))
                }
                go updater(signParties[dest[0].Index], msg, signErrCh)
            }

        case signData := <-signEndCh:
            atomic.AddInt32(&signEnded, 1)
            if atomic.LoadInt32(&signEnded) == int32(len(signPIDs)) {
                stdlog.Printf("Signing done. Received sign data from %d participants", signEnded)

                // ECDSA verify
                pkX, pkY := signKeys[0].ECDSAPub.X(), signKeys[0].ECDSAPub.Y()
                pk := ecdsa.PublicKey{
                    Curve: tss.S256(),
                    X:     pkX,
                    Y:     pkY,
                }
                ok := ecdsa.Verify(&pk, big.NewInt(42).Bytes(),
                    new(big.Int).SetBytes(signData.R),
                    new(big.Int).SetBytes(signData.S))

                if !ok {
                    panic("ECDSA verify failed")
                }
                stdlog.Println("ECDSA signing test done.")
                // END ECDSA verify

                return
            }
        }
    }
}
