// This file is MIT Licensed.
//
// Copyright 2017 Christian Reitwiessner
// Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
// The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
pragma solidity ^0.8.0;
library Pairing {
    struct G1Point {
        uint X;
        uint Y;
    }
    // Encoding of field elements is: X[0] * z + X[1]
    struct G2Point {
        uint[2] X;
        uint[2] Y;
    }
    /// @return the generator of G1
    function P1() pure internal returns (G1Point memory) {
        return G1Point(1, 2);
    }
    /// @return the generator of G2
    function P2() pure internal returns (G2Point memory) {
        return G2Point(
            [10857046999023057135944570762232829481370756359578518086990519993285655852781,
             11559732032986387107991004021392285783925812861821192530917403151452391805634],
            [8495653923123431417604973247489272438418190587263600148770280649306958101930,
             4082367875863433681332203403145435568316851327593401208105741076214120093531]
        );
    }
    /// @return the negation of p, i.e. p.addition(p.negate()) should be zero.
    function negate(G1Point memory p) pure internal returns (G1Point memory) {
        // The prime q in the base field F_q for G1
        uint q = 21888242871839275222246405745257275088696311157297823662689037894645226208583;
        if (p.X == 0 && p.Y == 0)
            return G1Point(0, 0);
        return G1Point(p.X, q - (p.Y % q));
    }
    /// @return r the sum of two points of G1
    function addition(G1Point memory p1, G1Point memory p2) internal view returns (G1Point memory r) {
        uint[4] memory input;
        input[0] = p1.X;
        input[1] = p1.Y;
        input[2] = p2.X;
        input[3] = p2.Y;
        bool success;
        assembly {
            success := staticcall(sub(gas(), 2000), 6, input, 0xc0, r, 0x60)
            // Use "invalid" to make gas estimation work
            switch success case 0 { invalid() }
        }
        require(success);
    }


    /// @return r the product of a point on G1 and a scalar, i.e.
    /// p == p.scalar_mul(1) and p.addition(p) == p.scalar_mul(2) for all points p.
    function scalar_mul(G1Point memory p, uint s) internal view returns (G1Point memory r) {
        uint[3] memory input;
        input[0] = p.X;
        input[1] = p.Y;
        input[2] = s;
        bool success;
        assembly {
            success := staticcall(sub(gas(), 2000), 7, input, 0x80, r, 0x60)
            // Use "invalid" to make gas estimation work
            switch success case 0 { invalid() }
        }
        require (success);
    }
    /// @return the result of computing the pairing check
    /// e(p1[0], p2[0]) *  .... * e(p1[n], p2[n]) == 1
    /// For example pairing([P1(), P1().negate()], [P2(), P2()]) should
    /// return true.
    function pairing(G1Point[] memory p1, G2Point[] memory p2) internal view returns (bool) {
        require(p1.length == p2.length);
        uint elements = p1.length;
        uint inputSize = elements * 6;
        uint[] memory input = new uint[](inputSize);
        for (uint i = 0; i < elements; i++)
        {
            input[i * 6 + 0] = p1[i].X;
            input[i * 6 + 1] = p1[i].Y;
            input[i * 6 + 2] = p2[i].X[1];
            input[i * 6 + 3] = p2[i].X[0];
            input[i * 6 + 4] = p2[i].Y[1];
            input[i * 6 + 5] = p2[i].Y[0];
        }
        uint[1] memory out;
        bool success;
        assembly {
            success := staticcall(sub(gas(), 2000), 8, add(input, 0x20), mul(inputSize, 0x20), out, 0x20)
            // Use "invalid" to make gas estimation work
            switch success case 0 { invalid() }
        }
        require(success);
        return out[0] != 0;
    }
    /// Convenience method for a pairing check for two pairs.
    function pairingProd2(G1Point memory a1, G2Point memory a2, G1Point memory b1, G2Point memory b2) internal view returns (bool) {
        G1Point[] memory p1 = new G1Point[](2);
        G2Point[] memory p2 = new G2Point[](2);
        p1[0] = a1;
        p1[1] = b1;
        p2[0] = a2;
        p2[1] = b2;
        return pairing(p1, p2);
    }
    /// Convenience method for a pairing check for three pairs.
    function pairingProd3(
            G1Point memory a1, G2Point memory a2,
            G1Point memory b1, G2Point memory b2,
            G1Point memory c1, G2Point memory c2
    ) internal view returns (bool) {
        G1Point[] memory p1 = new G1Point[](3);
        G2Point[] memory p2 = new G2Point[](3);
        p1[0] = a1;
        p1[1] = b1;
        p1[2] = c1;
        p2[0] = a2;
        p2[1] = b2;
        p2[2] = c2;
        return pairing(p1, p2);
    }
    /// Convenience method for a pairing check for four pairs.
    function pairingProd4(
            G1Point memory a1, G2Point memory a2,
            G1Point memory b1, G2Point memory b2,
            G1Point memory c1, G2Point memory c2,
            G1Point memory d1, G2Point memory d2
    ) internal view returns (bool) {
        G1Point[] memory p1 = new G1Point[](4);
        G2Point[] memory p2 = new G2Point[](4);
        p1[0] = a1;
        p1[1] = b1;
        p1[2] = c1;
        p1[3] = d1;
        p2[0] = a2;
        p2[1] = b2;
        p2[2] = c2;
        p2[3] = d2;
        return pairing(p1, p2);
    }
}

contract Verifier {
    using Pairing for *;
    struct VerifyingKey {
        Pairing.G1Point alpha;
        Pairing.G2Point beta;
        Pairing.G2Point gamma;
        Pairing.G2Point delta;
        Pairing.G1Point[] gamma_abc;
    }
    struct Proof {
        Pairing.G1Point a;
        Pairing.G2Point b;
        Pairing.G1Point c;
    }
    function verifyingKey() pure internal returns (VerifyingKey memory vk) {
        vk.alpha = Pairing.G1Point(uint256(0x07097342ba9d2a34d276e5f49193e087209acbf3115c2e85438297dc4305b3bf), uint256(0x1faef4cec49dd3329a9af152bf66e5a2c6b70e704b9bc34f0530ae688ef7db6c));
        vk.beta = Pairing.G2Point([uint256(0x2419e124699739e9b23bc647d05f29dec2b80be16754b132e9b615def13018c4), uint256(0x1df8752517c38751069c85229b05572644377bbb55ce7bfbde306c1c44bbafc7)], [uint256(0x14faa1ab9437a5057f6cbe7fe0170a4275a902f08baf1c12d653a8456ded8915), uint256(0x07c0c50ddcaa22dcdc2d14b2791e21223343889b1ac8daaa15b6a8977d4b7b28)]);
        vk.gamma = Pairing.G2Point([uint256(0x07784b7304f527a30b1c0a480cd8374b543be37c4ad914987f8f852a5febd3ac), uint256(0x27db18fccb5fbda1c80a62bd9b4700914b2d1784e27bea5ded2f1d4e6dc501f9)], [uint256(0x0bc82155a94ca084d9ce06e768a68372e89c969a385e5414dfefb8080ec518de), uint256(0x1b6aec947937811ea8f689972b6b5d125d216ba7ccdb0ecefba4fc4baae636fb)]);
        vk.delta = Pairing.G2Point([uint256(0x20fe9aa0cc3b98df25eec0ff00047b4fe04bc458e38645a812f7532b3b323ef8), uint256(0x018e40da8388b618b5d1902231ef1758d9bb4c52257e3730ba946d20ef9f51c9)], [uint256(0x0ad676a9c032bb6c3cf36ebe5fc8f13c4b176f0de832ebffe6c48e79ab9c1cf3), uint256(0x0731eed8c089a8be1fc015bd665d83c21d6e791da8a95759d0fcaee8f30dc5c2)]);
        vk.gamma_abc = new Pairing.G1Point[](19);
        vk.gamma_abc[0] = Pairing.G1Point(uint256(0x2b01da0243def88ea35ec19e9340bd0c1255648fbf08fabdef9db8587d82eeec), uint256(0x1e1c8392600006e8e1889a1e7cdc11bb391920e3e2a82dabb603c169959e72b7));
        vk.gamma_abc[1] = Pairing.G1Point(uint256(0x05a58e74434c3d560e375967fccb73c76b557d03e07c58abe1a6949bce38e795), uint256(0x09b2445f0a22f58cca7d644a2cbe0bce71184f626c5e9164f5b1c590ae484988));
        vk.gamma_abc[2] = Pairing.G1Point(uint256(0x02f4d0730e4e023d2f11e54fc9d2462ae4f49e275d5cfd10a48d9364e5884414), uint256(0x2d57bc7c364956750249f02376592b25b38969d3bbf1dff2eaa56c9b428f25b8));
        vk.gamma_abc[3] = Pairing.G1Point(uint256(0x0a907936bacace8c3a3f56c85c4313eee88b9dbaa517fad8a19cb4f9c4c1e1e0), uint256(0x0b8a3761b7c68d3089257a8303b01d0f871a679312b33b54bcc56ac222505c9e));
        vk.gamma_abc[4] = Pairing.G1Point(uint256(0x0e9b93185893717ee90ce1a72d9fa2a4ae42f099c86ca4e39a8b6d719d755dac), uint256(0x2494602c7c409e17a60198059550b332acada30dd5f4b69ab57180cdb70f4817));
        vk.gamma_abc[5] = Pairing.G1Point(uint256(0x0c49e3275fa305b4c847f4d6ab0959a8aa3c5866cf63b1af2deba1ce0fc44cb9), uint256(0x2ec25eef4a2d76d52b354aa4ad2fb78f848dd265b9fc1c73f8f34c5146ef8720));
        vk.gamma_abc[6] = Pairing.G1Point(uint256(0x27dbd107312416493b181b9bfc4f3fa8e77b74cbd8c9df5b785e2e3e66c5f6ef), uint256(0x043aa65a0915400b70e6538edb897533c0f18a7a3b1b1d2be9b79d355e710f77));
        vk.gamma_abc[7] = Pairing.G1Point(uint256(0x27da33c0a5f19dd064bcdf25b3e289fb2e2a6e8504f9c2c779c2178c9a4a88f9), uint256(0x236a8c6f43de3e9358a6dd89257b2d2b6149c1ee302e228a5c41ad70b95aaddf));
        vk.gamma_abc[8] = Pairing.G1Point(uint256(0x06abc9f8898ce0c5e0b10646f4005a9ca9cd314dc2fa7e590f934f0d4eb4ac86), uint256(0x2ffb0188f111eefe55dfe5574169cff563abdd2c1730b3ef7a7d66835fd4d44e));
        vk.gamma_abc[9] = Pairing.G1Point(uint256(0x176fe66e4f1aae82caa72580d46c771c204f22b7845e64da57fa0e0947b0e7fe), uint256(0x1555aaf54ab3304f474d17a6685f203012aedf26160fcb3157e99b295d3cf52d));
        vk.gamma_abc[10] = Pairing.G1Point(uint256(0x22d3ccf6abec9f2304e241fd0ae0fd34c05c730cad0cacaef68c4cd340866775), uint256(0x07d6c385704d03c46e09de4d91b57ed2ddcc38301a6c003fb11c6828b30b7904));
        vk.gamma_abc[11] = Pairing.G1Point(uint256(0x111202f8e40e81816f248636d7bd8abf21817992664462c7431e49a83c1dea9e), uint256(0x05339497a11edc954c5b5c77a3d5d159d21d3a19687bfe27af40d069f71ead61));
        vk.gamma_abc[12] = Pairing.G1Point(uint256(0x057b08e00f3a8db5b40d712f2d78957d9eb5a3f96dd472f1d461489818fa8daf), uint256(0x19a14b0d4b7b701694e5e11dbbe0189df1a618ff9dd5c1bccff31a4cd6a1178b));
        vk.gamma_abc[13] = Pairing.G1Point(uint256(0x0f51ddd28bbebf37308b595191b2609c233a65cdc35161d9985277d97ed2fcf8), uint256(0x0254d569ace8a7b467850c4f22d0fa48a67a9a5567de0cca167a9b1419a55245));
        vk.gamma_abc[14] = Pairing.G1Point(uint256(0x06029218595e62bccb77c37e372bb2f704d1c34db9318f4295cefbe68cc505b6), uint256(0x0cb56e31a5947da88c91b11614013d45863c8f1474543c64e6ed991cd260002a));
        vk.gamma_abc[15] = Pairing.G1Point(uint256(0x1e5ff842b3d96f5569762af1dc9280a44272b8762623b1ea8093134a47364212), uint256(0x1d5a0907e104bfef8e15e078aa54cede1860e89a776fb3fd49b03340380b6697));
        vk.gamma_abc[16] = Pairing.G1Point(uint256(0x1735762be511c09c9518e0ce37d6ec8882070273f73cebe85c180ca39a7e542f), uint256(0x12dda1e4911530e677b2a6e1e9e3184332c6137c02a4effa0707ed2a77fff6ad));
        vk.gamma_abc[17] = Pairing.G1Point(uint256(0x0a6d2de3deb610cf375bced86e69d41b73fb3d0bcb9c902fa005bc500d5cb4b5), uint256(0x2cf90e4aa75c3b1cd468c7b75f14b3c82fd19483b85ceda3e764937f2f5d16d4));
        vk.gamma_abc[18] = Pairing.G1Point(uint256(0x14392dec6c1df1bde175bc971381b95cf6bfccf724d88325008d541e2109025a), uint256(0x2e84e19fb988122ee704fb9c183c4931bb4f1fe95256ccf4f67abc5a66ba06c2));
    }
    function verify(uint[] memory input, Proof memory proof) internal view returns (uint) {
        uint256 snark_scalar_field = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
        VerifyingKey memory vk = verifyingKey();
        require(input.length + 1 == vk.gamma_abc.length);
        // Compute the linear combination vk_x
        Pairing.G1Point memory vk_x = Pairing.G1Point(0, 0);
        for (uint i = 0; i < input.length; i++) {
            require(input[i] < snark_scalar_field);
            vk_x = Pairing.addition(vk_x, Pairing.scalar_mul(vk.gamma_abc[i + 1], input[i]));
        }
        vk_x = Pairing.addition(vk_x, vk.gamma_abc[0]);
        if(!Pairing.pairingProd4(
             proof.a, proof.b,
             Pairing.negate(vk_x), vk.gamma,
             Pairing.negate(proof.c), vk.delta,
             Pairing.negate(vk.alpha), vk.beta)) return 1;
        return 0;
    }
    function verifyTx(
            Proof memory proof, uint[18] memory input
        ) public view returns (bool r) {
        uint[] memory inputValues = new uint[](18);
        
        for(uint i = 0; i < input.length; i++){
            inputValues[i] = input[i];
        }
        if (verify(inputValues, proof) == 0) {
            return true;
        } else {
            return false;
        }
    }
}
