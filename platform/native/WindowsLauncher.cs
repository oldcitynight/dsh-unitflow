// SPDX-License-Identifier: GPL-3.0-only
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace UnitFlow {
  public static class WindowsLauncher {
    [StructLayout(LayoutKind.Sequential)]
    struct SidAttributes { public IntPtr sid; public uint attributes; }
    [StructLayout(LayoutKind.Sequential)]
    struct TokenMandatoryLabel { public SidAttributes label; }
    [StructLayout(LayoutKind.Sequential)]
    struct Capabilities { public IntPtr sid, capabilities; public uint count, reserved; }
    [StructLayout(LayoutKind.Sequential)]
    struct Startup {
      public int size;
      public IntPtr reserved, desktop, title;
      public int x, y, width, height, cols, rows, fill, flags;
      public short show, reservedSize;
      public IntPtr reservedData, stdin, stdout, stderr;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct ExtendedStartup { public Startup startup; public IntPtr attributes; }
    [StructLayout(LayoutKind.Sequential)]
    struct ProcessInfo { public IntPtr process, thread; public int pid, tid; }
    [StructLayout(LayoutKind.Sequential)]
    struct BasicLimits {
      public long processTime, jobTime; public uint flags;
      public UIntPtr minWorkingSet, maxWorkingSet; public uint active;
      public UIntPtr affinity; public uint priority, scheduling;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct Limits {
      public BasicLimits basic;
      public ulong readOps, writeOps, otherOps, readBytes, writeBytes, otherBytes;
      public UIntPtr processMemory, jobMemory, peakProcessMemory, peakJobMemory;
    }
    [DllImport("kernel32", SetLastError=true)] static extern IntPtr CreateJobObject(IntPtr security, string name);
    [DllImport("kernel32", SetLastError=true)] static extern bool SetInformationJobObject(IntPtr job, int type, ref Limits limits, int size);
    [DllImport("kernel32", SetLastError=true)] static extern bool TerminateJobObject(IntPtr job, uint exitCode);
    [DllImport("kernel32", SetLastError=true)] static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, uint flags, ref IntPtr bytes);
    [DllImport("kernel32", SetLastError=true)] static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr key, IntPtr value, IntPtr size, IntPtr previous, IntPtr returned);
    [DllImport("kernel32")] static extern void DeleteProcThreadAttributeList(IntPtr list);
    [DllImport("kernel32")] static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32")] static extern IntPtr GetStdHandle(int index);
    [DllImport("kernel32")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32", SetLastError=true)] static extern bool DuplicateHandle(IntPtr src, IntPtr h, IntPtr dst, out IntPtr dup, uint access, bool inherit, uint options);
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool CreateProcessW(string app, StringBuilder args, IntPtr ps, IntPtr ts, bool inherit, uint flags, IntPtr env, string cwd, ref ExtendedStartup info, out ProcessInfo pi);
    [DllImport("advapi32", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool CreateProcessAsUserW(IntPtr token, string app, StringBuilder args, IntPtr ps, IntPtr ts, bool inherit, uint flags, IntPtr env, string cwd, ref ExtendedStartup info, out ProcessInfo pi);
    [DllImport("advapi32", SetLastError=true)] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32", SetLastError=true)] static extern bool CreateRestrictedToken(IntPtr input, uint flags, int disableCount, IntPtr disable, int deleteCount, IntPtr delete, int restrictCount, [In] SidAttributes[] restrict, out IntPtr token);
    [DllImport("advapi32", SetLastError=true)] static extern bool SetTokenInformation(IntPtr token, int kind, ref TokenMandatoryLabel label, int bytes);
    [DllImport("userenv", CharSet=CharSet.Unicode)] static extern int CreateAppContainerProfile(string name, string display, string description, IntPtr caps, uint count, out IntPtr sid);
    [DllImport("userenv", CharSet=CharSet.Unicode)] static extern int DeleteAppContainerProfile(string name);
    [DllImport("userenv", CharSet=CharSet.Unicode)] static extern int DeriveAppContainerSidFromAppContainerName(string name, out IntPtr sid);
    [DllImport("kernelbase", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool DeriveCapabilitySidsFromName(string name, out IntPtr groups, out uint groupCount,
                                                    out IntPtr caps, out uint capCount);
    [DllImport("kernel32")] static extern IntPtr LocalFree(IntPtr ptr);
    [DllImport("advapi32")] static extern IntPtr FreeSid(IntPtr sid);
    [DllImport("kernel32", SetLastError=true)] static extern uint WaitForSingleObject(IntPtr h, uint timeout);
    [DllImport("kernel32", SetLastError=true)] static extern bool GetExitCodeProcess(IntPtr h, out uint code);
    const int SE_FILE_OBJECT = 1;
    const uint OWNER_SECURITY_INFORMATION = 0x00000001;
    const uint DACL_SECURITY_INFORMATION = 0x00000004;
    const uint LABEL_SECURITY_INFORMATION = 0x10;
    const uint PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000;
    const uint UNPROTECTED_DACL_SECURITY_INFORMATION = 0x20000000;
    const ushort SE_DACL_PROTECTED = 0x1000;
    const uint SDDL_REVISION_1 = 1;
    const uint ACL_REVISION = 2;
    const uint NO_INHERITANCE = 0x0;
    const uint OBJECT_INHERIT_ACE = 0x1;
    const uint CONTAINER_INHERIT_ACE = 0x2;
    const uint SYSTEM_MANDATORY_LABEL_NO_WRITE_UP = 0x1;
    const int GRANT_ACCESS = 1;
    const int DENY_ACCESS = 3;
    const int REVOKE_ACCESS = 4;
    const int TRUSTEE_IS_SID = 0;
    const int TRUSTEE_IS_UNKNOWN = 0;
    const int AclSizeInformation = 2;
    const byte ACCESS_ALLOWED_ACE_TYPE = 0;
    const byte ACCESS_DENIED_ACE_TYPE = 1;
    const byte OBJECT_INHERIT_ACE_FLAG = 0x01;
    const byte CONTAINER_INHERIT_ACE_FLAG = 0x02;
    const byte INHERIT_ONLY_ACE = 0x08;
    const byte INHERITED_ACE = 0x10;
    const uint GENERIC_READ = 0x80000000u;
    const uint DELETE_ACCESS = 0x00010000u;
    const uint READ_CONTROL = 0x00020000u;
    const uint WRITE_DAC = 0x00040000u;
    const uint WRITE_OWNER = 0x00080000u;
    const uint FILE_READ_ATTRIBUTES = 0x00000080u;
    const uint FILE_SHARE_READ = 0x00000001u;
    const uint FILE_SHARE_WRITE = 0x00000002u;
    const uint FILE_SHARE_DELETE = 0x00000004u;
    const uint OPEN_EXISTING = 3u;
    const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000u;
    const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000u;
    const uint FILE_ATTRIBUTE_DIRECTORY = 0x00000010u;
    const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400u;
    const uint MOVEFILE_REPLACE_EXISTING = 0x00000001u;
    const uint MOVEFILE_WRITE_THROUGH = 0x00000008u;
    const int SID_NAME_USE_USER = 1;
    const int FileBasicInfo = 0;
    const int FileDispositionInfo = 4;
    const int FileIdInfoClass = 18;
    const int MAX_SHARED_STATE_BYTES = 1024 * 1024;
    const int MaxInputPathListCount = 4096;
    const int MaxJournalPathListCount = 4112;
    const int MaxJournalNullDaclCount = 1 + MaxJournalPathListCount + MaxInputPathListCount;
    const uint STATE_WRITE_MODIFY_MASK = 0x000D0116u;
    // Privileged DACL/ownership rights forbidden on machine-wide state files for
    // any non-owner principal (only SYSTEM, Administrators, and workspaceOwnerSid
    // may hold WRITE_DAC | WRITE_OWNER | ACCESS_SYSTEM_SECURITY | MAXIMUM_ALLOWED).
    const uint STATE_NON_OWNER_FORBIDDEN_MASK = 0x030C0000u;
    // Exact mask for AUTHORIZED_USER_STATE_FILE_RIGHTS (Read | Write |
    // ReadPermissions | Delete | Synchronize = 0x0013019F; ZERO WRITE_DAC /
    // WRITE_OWNER / FullControl). Also used to bound OWNER RIGHTS (S-1-3-4) ACEs.
    const uint AUTHORIZED_USER_STATE_FILE_MASK = 0x0013019Fu;
    // Allowed non-inheriting sticky-directory rights for Authenticated Users:
    // ListDirectory (0x1) | CreateFiles (0x2) | AppendData (0x4) | Traverse (0x20) |
    // ReadAttributes (0x80) | ReadPermissions (0x20000) | Synchronize (0x100000).
    // Listing opaque SHA-256 state filenames reveals zero plaintext workspace paths
    // while enabling standard workspace owners to discover and sweep orphan records.
    const uint AUTH_USERS_STICKY_ALLOWED_MASK = 0x001200A7u;
    // Required non-inheriting sticky-directory rights for Authenticated Users:
    // ListDirectory (0x1) | CreateFiles (0x2) | Traverse (0x20) = 0x00000023.
    // Rejects un-upgraded 0x001200A6 directories lacking ListDirectory so
    // standard workspace owners can always enumerate and sweep orphan records.
    const uint AUTH_USERS_STICKY_REQUIRED_MASK = 0x00000023u;
    // Any write, create, append, delete, write-EA, write-attributes,
    // delete-child, change-permissions, take-ownership, ACCESS_SYSTEM_SECURITY,
    // or MAXIMUM_ALLOWED bit is forbidden for arbitrary non-admin SIDs.
    const uint SHARED_DIR_NON_ADMIN_MUTATE_MASK = 0x030D0156u;
    static readonly SecurityIdentifier OwnerRightsSid = new SecurityIdentifier("S-1-3-4");

    [StructLayout(LayoutKind.Sequential)]
    struct ByHandleFileInformation {
      public uint FileAttributes;
      public uint CreationTimeLow, CreationTimeHigh;
      public uint LastAccessTimeLow, LastAccessTimeHigh;
      public uint LastWriteTimeLow, LastWriteTimeHigh;
      public uint VolumeSerialNumber;
      public uint FileSizeHigh, FileSizeLow;
      public uint NumberOfLinks;
      public uint FileIndexHigh, FileIndexLow;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct FileBasicInfoData {
      public long CreationTime;
      public long LastAccessTime;
      public long LastWriteTime;
      public long ChangeTime;
      public uint FileAttributes;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct FileDispositionInfoData {
      [MarshalAs(UnmanagedType.U1)]
      public bool DeleteFile;
    }
    [StructLayout(LayoutKind.Sequential, Size = 24)]
    struct FILE_ID_INFO {
      public ulong VolumeSerialNumber;
      public ulong FileIdLow;
      public ulong FileIdHigh;
    }
    [StructLayout(LayoutKind.Explicit, Size = 24)]
    struct FILE_ID_DESCRIPTOR {
      [FieldOffset(0)] public uint dwSize;
      [FieldOffset(4)] public int Type;
      [FieldOffset(8)] public long FileId;
      [FieldOffset(8)] public ulong ExtendedFileIdLow;
      [FieldOffset(16)] public ulong ExtendedFileIdHigh;
    }
    const int FILE_ID_TYPE_FILE_ID = 0;
    const int FILE_ID_TYPE_EXTENDED_FILE_ID = 2;
    enum ByIdOpenStatus {
      Found = 0,
      ConfirmedDeletedOnMatchingVolume = 1,
      VolumeUnavailable = 2,
      BlockedReparse = 3,
      UnexpectedTarget = 4,
    }
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern SafeFileHandle CreateFileW(string fileName, uint desiredAccess, uint shareMode,
      IntPtr securityAttributes, uint creationDisposition, uint flagsAndAttributes, IntPtr templateFile);
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool GetVolumePathNameW(string lpszFileName, StringBuilder lpszVolumePathName, uint cchBufferLength);
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool GetVolumeNameForVolumeMountPointW(string lpszVolumeMountPoint, StringBuilder lpszVolumeName, uint cchBufferLength);
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern IntPtr FindFirstVolumeW(StringBuilder lpszVolumeName, uint cchBufferLength);
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool FindNextVolumeW(IntPtr hFindVolume, StringBuilder lpszVolumeName, uint cchBufferLength);
    [DllImport("kernel32", SetLastError=true)]
    static extern bool FindVolumeClose(IntPtr hFindVolume);
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool GetVolumeInformationW(string lpRootPathName, StringBuilder lpVolumeNameBuffer, uint nVolumeNameSize,
      out uint lpVolumeSerialNumber, out uint lpMaximumComponentLength, out uint lpFileSystemFlags,
      StringBuilder lpFileSystemNameBuffer, uint nFileSystemNameSize);
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool GetVolumeInformationByHandleW(SafeFileHandle hFile, StringBuilder lpVolumeNameBuffer, uint nVolumeNameSize,
      out uint lpVolumeSerialNumber, out uint lpMaximumComponentLength, out uint lpFileSystemFlags,
      StringBuilder lpFileSystemNameBuffer, uint nFileSystemNameSize);
    [DllImport("kernel32", SetLastError=true)]
    static extern SafeFileHandle OpenFileById(SafeFileHandle hVolumeHint, ref FILE_ID_DESCRIPTOR lpFileId,
      uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwFlagsAndAttributes);
    [DllImport("kernel32", SetLastError=true)]
    static extern bool ReadFile(SafeFileHandle hFile, byte[] buffer, uint numberOfBytesToRead,
      out uint numberOfBytesRead, IntPtr overlapped);
    [DllImport("kernel32", SetLastError=true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle hFile, out ByHandleFileInformation info);
    [DllImport("kernel32", SetLastError=true)]
    static extern bool GetFileInformationByHandleEx(SafeFileHandle hFile, int fileInformationClass,
      out FileBasicInfoData fileInformation, uint bufferSize);
    [DllImport("kernel32", SetLastError=true)]
    static extern bool GetFileInformationByHandleEx(SafeFileHandle hFile, int fileInformationClass,
      out FILE_ID_INFO fileInformation, uint bufferSize);
    [DllImport("kernel32", SetLastError=true)]
    static extern bool SetFileInformationByHandle(SafeFileHandle hFile, int fileInformationClass,
      ref FileDispositionInfoData fileInformation, uint bufferSize);
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool MoveFileExW(string lpExistingFileName, string lpNewFileName, uint dwFlags);

    [StructLayout(LayoutKind.Sequential)]
    struct TrusteeW {
      public IntPtr pMultipleTrustee;
      public int MultipleTrusteeOperation;
      public int TrusteeForm;
      public int TrusteeType;
      public IntPtr ptstrName;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct ExplicitAccessW {
      public uint grfAccessPermissions;
      public int grfAccessMode;
      public uint grfInheritance;
      public TrusteeW Trustee;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct AclSizeInfo {
      public uint AceCount;
      public uint AclBytesInUse;
      public uint AclBytesFree;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct AceHeader {
      public byte AceType;
      public byte AceFlags;
      public ushort AceSize;
    }

    [DllImport("advapi32", CharSet=CharSet.Unicode)]
    static extern uint GetNamedSecurityInfoW(string objectName, int objectType, uint securityInfo,
      out IntPtr sidOwner, out IntPtr sidGroup, out IntPtr dacl, out IntPtr sacl, out IntPtr securityDescriptor);
    [DllImport("advapi32", CharSet=CharSet.Unicode)]
    static extern uint SetNamedSecurityInfoW(string objectName, int objectType, uint securityInfo,
      IntPtr sidOwner, IntPtr sidGroup, IntPtr dacl, IntPtr sacl);
    [DllImport("advapi32")]
    static extern uint GetSecurityInfo(SafeFileHandle handle, int objectType, uint securityInfo,
      out IntPtr sidOwner, out IntPtr sidGroup, out IntPtr dacl, out IntPtr sacl, out IntPtr securityDescriptor);
    [DllImport("advapi32")]
    static extern uint SetSecurityInfo(SafeFileHandle handle, int objectType, uint securityInfo,
      IntPtr sidOwner, IntPtr sidGroup, IntPtr dacl, IntPtr sacl);
    [DllImport("advapi32", CharSet=CharSet.Unicode)]
    static extern uint SetEntriesInAclW(uint countOfExplicitEntries, ref ExplicitAccessW listOfExplicitEntries,
      IntPtr oldAcl, out IntPtr newAcl);
    [DllImport("advapi32", SetLastError=true)]
    static extern bool GetAclInformation(IntPtr acl, out AclSizeInfo aclInformation, uint aclInformationLength, int aclInformationClass);
    [DllImport("advapi32", SetLastError=true)]
    static extern bool GetAce(IntPtr acl, uint aceIndex, out IntPtr ace);
    [DllImport("advapi32", SetLastError=true)]
    static extern bool DeleteAce(IntPtr acl, uint aceIndex);
    [DllImport("advapi32")]
    static extern bool EqualSid(IntPtr sid1, IntPtr sid2);
    [DllImport("advapi32")]
    static extern bool IsValidSid(IntPtr sid);
    [DllImport("advapi32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool LookupAccountSidW(string lpSystemName, IntPtr lpSid, StringBuilder lpName, ref uint cchName,
      StringBuilder lpReferencedDomainName, ref uint cchReferencedDomainName, out int peUse);
    [DllImport("advapi32", SetLastError=true)]
    static extern bool GetSecurityDescriptorControl(IntPtr securityDescriptor, out ushort control, out uint revision);
    [DllImport("advapi32", SetLastError=true)]
    static extern bool InitializeAcl(IntPtr acl, uint aclLength, uint aclRevision);
    [DllImport("advapi32", SetLastError=true)]
    static extern bool AddAce(IntPtr acl, uint aceRevision, uint startingAceIndex, IntPtr aceList, uint aceListLength);
    [DllImport("advapi32", SetLastError=true)]
    static extern bool AddMandatoryAce(IntPtr acl, uint aceRevision, uint aceFlags, uint mandatoryPolicy, IntPtr labelSid);
    [DllImport("advapi32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(IntPtr securityDescriptor, uint stringSDRevision,
      uint securityInformation, out IntPtr stringSecurityDescriptor, out uint stringSecurityDescriptorLen);
    [DllImport("advapi32", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string stringSecurityDescriptor, uint stringSDRevision,
      out IntPtr securityDescriptor, out uint securityDescriptorSize);
    [DllImport("advapi32", SetLastError=true)]
    static extern bool GetSecurityDescriptorDacl(IntPtr securityDescriptor, out bool daclPresent, out IntPtr dacl, out bool daclDefaulted);
    [DllImport("advapi32", SetLastError=true)]
    static extern bool GetSecurityDescriptorSacl(IntPtr securityDescriptor, out bool saclPresent, out IntPtr sacl, out bool saclDefaulted);

    static void Check(bool ok) { if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error()); }
    sealed class Resources : IDisposable {
      readonly Stack<Action> cleanup = new Stack<Action>();
      public void Own(Action action) { cleanup.Push(action); }
      public IntPtr Buffer(int n) { IntPtr p = Marshal.AllocHGlobal(n); Own(delegate { Marshal.FreeHGlobal(p); }); return p; }
      public IntPtr Sid(SecurityIdentifier s) {
        byte[] raw = new byte[s.BinaryLength]; s.GetBinaryForm(raw, 0);
        IntPtr p = Buffer(raw.Length); Marshal.Copy(raw, 0, p, raw.Length); return p;
      }
      public void Dispose() {
        Exception failure = null;
        while (cleanup.Count > 0) try { cleanup.Pop()(); } catch (Exception e) { failure = e; }
        if (failure != null) throw failure;
      }
    }

    static uint GetAclAceCount(IntPtr acl) {
      if (acl == IntPtr.Zero) return 0;
      AclSizeInfo info;
      if (!GetAclInformation(acl, out info, (uint)Marshal.SizeOf(typeof(AclSizeInfo)), AclSizeInformation)) {
        int e = Marshal.GetLastWin32Error();
        throw new IOException("Failed to inspect ACL size information: " + new Win32Exception(e).Message, new Win32Exception(e));
      }
      return info.AceCount;
    }

    static bool IsTargetInvocationAce(IntPtr acePtr, AceHeader header, IntPtr targetSid, byte targetAceType) {
      if ((header.AceFlags & INHERITED_ACE) != 0) return false;
      if (header.AceType != targetAceType || header.AceSize < 16) return false;
      IntPtr aceSid = new IntPtr(acePtr.ToInt64() + 8);
      return IsValidSid(aceSid) && EqualSid(aceSid, targetSid);
    }

    static bool HasExplicitSidAce(IntPtr acl, IntPtr targetSid, byte targetAceType) {
      uint aceCount = GetAclAceCount(acl);
      for (uint i = 0; i < aceCount; ++i) {
        IntPtr acePtr;
        if (!GetAce(acl, i, out acePtr)) continue;
        AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
        if (IsTargetInvocationAce(acePtr, header, targetSid, targetAceType)) return true;
      }
      return false;
    }

    static bool HasLeadingFullDeny(IntPtr acl, IntPtr sid, bool dir) {
      if (acl == IntPtr.Zero) return false;
      AclSizeInfo info;
      Check(GetAclInformation(acl, out info, (uint)Marshal.SizeOf(typeof(AclSizeInfo)), AclSizeInformation));
      uint full = (uint)FileSystemRights.FullControl;
      for (uint i = 0; i < info.AceCount; ++i) {
        IntPtr p;
        Check(GetAce(acl, i, out p));
        AceHeader h = (AceHeader)Marshal.PtrToStructure(p, typeof(AceHeader));
        if (h.AceType != ACCESS_DENIED_ACE_TYPE || (h.AceFlags & INHERITED_ACE) != 0 || h.AceSize < 16) {
          return false;
        }
        if (h.AceFlags != (dir ? 3 : 0)) continue;
        uint mask = unchecked((uint)Marshal.ReadInt32(p, 4));
        if ((mask & full) != full) continue;
        IntPtr s = IntPtr.Add(p, 8);
        if (16 + 4 * Marshal.ReadByte(s, 1) == h.AceSize && IsValidSid(s) && EqualSid(s, sid)) {
          return true;
        }
      }
      return false;
    }

    static List<byte[]> SnapshotUnrelatedAces(IntPtr acl, IntPtr targetSid, byte targetAceType) {
      var snapshot = new List<byte[]>();
      uint aceCount = GetAclAceCount(acl);
      for (uint i = 0; i < aceCount; ++i) {
        IntPtr acePtr;
        if (!GetAce(acl, i, out acePtr)) continue;
        AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
        if (IsTargetInvocationAce(acePtr, header, targetSid, targetAceType)) continue;
        if (header.AceSize < 4) continue;
        byte[] rawAce = new byte[header.AceSize];
        Marshal.Copy(acePtr, rawAce, 0, header.AceSize);
        snapshot.Add(rawAce);
      }
      return snapshot;
    }

    static bool AceBytesEqual(byte[] a, byte[] b) {
      if (a.Length != b.Length) return false;
      for (int i = 0; i < a.Length; ++i) {
        if (a[i] != b[i]) return false;
      }
      return true;
    }

    static bool AllUnrelatedAcesPreserved(List<byte[]> beforeAces, List<byte[]> afterAces) {
      if (beforeAces.Count == 0) return true;
      bool[] matched = new bool[afterAces.Count];
      for (int i = 0; i < beforeAces.Count; ++i) {
        bool found = false;
        for (int j = 0; j < afterAces.Count; ++j) {
          if (!matched[j] && AceBytesEqual(beforeAces[i], afterAces[j])) {
            matched[j] = true;
            found = true;
            break;
          }
        }
        if (!found) return false;
      }
      return true;
    }

    static bool DaclAcesExactMatch(List<byte[]> beforeAces, List<byte[]> afterAces) {
      return beforeAces.Count == afterAces.Count && AllUnrelatedAcesPreserved(beforeAces, afterAces);
    }

    static bool IsNullDacl(string path) {
      if (!Directory.Exists(path) && !File.Exists(path)) return false;
      if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
        throw new IOException("Reparse point in sandbox grant");
      IntPtr owner, group, dacl, sacl, sd;
      uint err = GetNamedSecurityInfoW(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
        out owner, out group, out dacl, out sacl, out sd);
      if (err != 0)
        throw new IOException("Failed to inspect DACL on " + path + ": " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      try {
        return dacl == IntPtr.Zero;
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    static uint ExpandGenericFileRights(uint mask) {
      uint expanded = mask & 0x0FFFFFFFu;
      if ((mask & 0x10000000u) != 0) expanded |= 0x001F01FFu; // GENERIC_ALL -> FILE_ALL_ACCESS
      if ((mask & 0x80000000u) != 0) expanded |= 0x00120089u; // GENERIC_READ -> FILE_GENERIC_READ
      if ((mask & 0x40000000u) != 0) expanded |= 0x00120116u; // GENERIC_WRITE -> FILE_GENERIC_WRITE
      if ((mask & 0x20000000u) != 0) expanded |= 0x001200A0u; // GENERIC_EXECUTE -> FILE_GENERIC_EXECUTE
      return expanded;
    }

    static bool SidMatchesAny(IntPtr candidateSid, List<IntPtr> targets) {
      for (int i = 0; i < targets.Count; ++i) {
        if (EqualSid(candidateSid, targets[i])) return true;
      }
      return false;
    }

    static bool DaclGrantsSidSet(IntPtr dacl, bool isDir, uint requiredMask, List<IntPtr> allowSids, List<IntPtr> denySids) {
      if (dacl == IntPtr.Zero) return true;
      uint aceCount = GetAclAceCount(dacl);
      uint remaining = requiredMask;
      for (uint i = 0; i < aceCount; ++i) {
        IntPtr acePtr;
        if (!GetAce(dacl, i, out acePtr)) return false;
        AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
        if ((header.AceFlags & INHERIT_ONLY_ACE) != 0) continue;
        if (header.AceType != ACCESS_ALLOWED_ACE_TYPE && header.AceType != ACCESS_DENIED_ACE_TYPE) return false;
        if (header.AceSize < 16) return false;
        uint aceMask = ExpandGenericFileRights(unchecked((uint)Marshal.ReadInt32(acePtr, 4)));
        IntPtr aceSid = new IntPtr(acePtr.ToInt64() + 8);
        if (!IsValidSid(aceSid)) return false;
        if (header.AceType == ACCESS_DENIED_ACE_TYPE) {
          if (SidMatchesAny(aceSid, denySids) && (aceMask & remaining) != 0) return false;
        } else if (SidMatchesAny(aceSid, allowSids)) {
          bool inheritable = !isDir ||
            ((header.AceFlags & (OBJECT_INHERIT_ACE_FLAG | CONTAINER_INHERIT_ACE_FLAG)) == (OBJECT_INHERIT_ACE_FLAG | CONTAINER_INHERIT_ACE_FLAG));
          if (inheritable) {
            remaining &= ~aceMask;
            if (remaining == 0) return true;
          }
        }
      }
      return remaining == 0;
    }

    // For restricted-token-acl-job, check whether the target workspace's existing
    // DACL already grants BOTH the current user/logon primary token AND the
    // restricted SID list ([invocationSid, RESTRICTED_CODE]) the required access
    // (including a NULL DACL). When already granted, skip mutating the workspace
    // DACL completely to eliminate the read-modify-write window entirely.
    static bool DaclAlreadyGrantsRestrictedAccess(string path, FileSystemRights requiredRights, SecurityIdentifier invocationSid) {
      requiredRights |= FileSystemRights.Synchronize;
      if (!Directory.Exists(path) && !File.Exists(path)) return false;
      if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
        throw new IOException("Reparse point in sandbox grant");
      bool isDir = Directory.Exists(path);
      IntPtr owner, group, oldDacl, sacl, sd;
      uint err = GetNamedSecurityInfoW(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
        out owner, out group, out oldDacl, out sacl, out sd);
      if (err != 0)
        throw new IOException("Failed to read DACL on " + path + ": " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      try {
        if (oldDacl == IntPtr.Zero) return true;
        uint requiredMask = ExpandGenericFileRights(unchecked((uint)requiredRights));
        using (var r = new Resources()) {
          var identity = WindowsIdentity.GetCurrent();
          var primaryAllow = new List<IntPtr>();
          var primaryDeny = new List<IntPtr>();
          IntPtr userPtr = r.Sid(identity.User);
          primaryAllow.Add(userPtr);
          primaryDeny.Add(userPtr);
          IntPtr worldPtr = r.Sid(new SecurityIdentifier(WellKnownSidType.WorldSid, null));
          IntPtr authPtr = r.Sid(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null));
          primaryAllow.Add(worldPtr);
          primaryAllow.Add(authPtr);
          primaryDeny.Add(worldPtr);
          primaryDeny.Add(authPtr);
          if (identity.Groups != null) {
            foreach (IdentityReference grp in identity.Groups) {
              var grpSid = grp as SecurityIdentifier;
              if (grpSid != null) primaryDeny.Add(r.Sid(grpSid));
            }
          }
          var restrictedSids = new List<IntPtr>();
          restrictedSids.Add(r.Sid(invocationSid));
          restrictedSids.Add(r.Sid(new SecurityIdentifier(WellKnownSidType.RestrictedCodeSid, null)));
          return DaclGrantsSidSet(oldDacl, isDir, requiredMask, primaryAllow, primaryDeny) &&
                 DaclGrantsSidSet(oldDacl, isDir, requiredMask, restrictedSids, restrictedSids);
        }
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    static void DeleteExplicitSidAces(IntPtr acl, IntPtr targetSid, byte targetAceType) {
      if (acl == IntPtr.Zero) return;
      uint aceCount = GetAclAceCount(acl);
      for (int i = (int)aceCount - 1; i >= 0; --i) {
        IntPtr acePtr;
        if (!GetAce(acl, (uint)i, out acePtr)) continue;
        AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
        if (IsTargetInvocationAce(acePtr, header, targetSid, targetAceType)) {
          if (!DeleteAce(acl, (uint)i)) {
            int e = Marshal.GetLastWin32Error();
            throw new IOException("Failed to delete invocation-specific sandbox ACE: " + new Win32Exception(e).Message, new Win32Exception(e));
          }
        }
      }
    }

    // NTFS / Win32 provides no atomic single-ACE compare-and-swap DACL syscall:
    // Tier 1 (mxc-processcontainer) performs ZERO workspace DACL mutations via
    // Windows's kernel filter driver, while Tier 2/3 (appcontainer-lpac-job /
    // restricted-token-acl-job) serialize all UnitFlow launchers via the
    // machine-wide per-path Global\ mutex, skip unnecessary DACL mutations
    // whenever existing access already suffices (or external privateRoots in
    // AppContainer), and use single pinned-handle OCC re-verification
    // (FILE_BASIC_INFO.ChangeTime + GetSecurityInfo(handle)) immediately before
    // SetSecurityInfo(handle) to minimize the irreducible Win32 kernel window
    // and retry on concurrent external ACL edits.
    static void ChangeRule(string path, SecurityIdentifier sid, FileSystemRights rights, AccessControlType type, bool add, bool restoreNullDaclIfEmpty = false, string expectedFileId = null) {
      if (String.IsNullOrEmpty(path)) return;
      if (add && type == AccessControlType.Allow) {
        rights |= FileSystemRights.Synchronize;
      }
      string pathHash = !String.IsNullOrEmpty(expectedFileId) ? Sha256Hex(expectedFileId) : PathStateHash(path);
      Serialized("Path-" + pathHash, delegate {
        byte targetAceType = type == AccessControlType.Allow ? ACCESS_ALLOWED_ACE_TYPE : ACCESS_DENIED_ACE_TYPE;
        byte[] sidBytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(sidBytes, 0);
        IntPtr sidPtr = Marshal.AllocHGlobal(sidBytes.Length);
        try {
          Marshal.Copy(sidBytes, 0, sidPtr, sidBytes.Length);
          SafeFileHandle handle = CreateFileW(
            path,
            READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            IntPtr.Zero,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            IntPtr.Zero);
          try {
            ByHandleFileInformation handleInfo;
            bool fallbackToFileId = false;
            if (handle.IsInvalid) {
              int openErr = Marshal.GetLastWin32Error();
              if (!add && !String.IsNullOrEmpty(expectedFileId) && (openErr == 2 || openErr == 3 || openErr == 5)) {
                fallbackToFileId = true;
                handleInfo = new ByHandleFileInformation();
              } else {
                if (openErr == 2 || openErr == 3) return;
                if (openErr == 5)
                  throw new UnauthorizedAccessException("Access denied opening handle for DACL update on " + path);
                throw new IOException("Failed to open handle for DACL update on " + path + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
              }
            } else {
              if (!GetFileInformationByHandle(handle, out handleInfo)) {
                int infoErr = Marshal.GetLastWin32Error();
                throw new IOException("Failed to inspect handle attributes on " + path + ": " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
              }
              if (add && String.IsNullOrEmpty(expectedFileId)) {
                throw new IOException("Refusing to apply sandbox ACE without a persisted verified File-ID on " + path);
              }
              if (!String.IsNullOrEmpty(expectedFileId)) {
                bool isReparse = (handleInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
                bool handleMatches = !isReparse && HandleMatchesExpectedFileIdentity(handle, handleInfo, expectedFileId);
                if (!add) {
                  if (isReparse || !handleMatches) {
                    fallbackToFileId = true;
                  }
                } else if (!handleMatches) {
                  throw new IOException("Sandbox target File-ID changed before DACL update on " + path);
                }
              }
            }
            if (fallbackToFileId) {
              handle.Dispose();
              handle = null;
              SafeFileHandle pinnedHandle;
              ByIdOpenStatus byIdStatus;
              if (!OpenHandleByNtfsFileId(path, expectedFileId, READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES, out pinnedHandle, out byIdStatus)) {
                if (byIdStatus == ByIdOpenStatus.ConfirmedDeletedOnMatchingVolume) return;
                if (byIdStatus == ByIdOpenStatus.BlockedReparse)
                  throw new IOException("Target directory for File-ID " + expectedFileId + " is a reparse point; preserving .acl journal for DACL cleanup");
                if (byIdStatus == ByIdOpenStatus.UnexpectedTarget)
                  throw new IOException("File-ID lookup returned unexpected or unverified target for " + expectedFileId + "; preserving .acl journal for DACL cleanup");
                throw new IOException("Volume for File-ID " + expectedFileId + " is currently unavailable; preserving .acl journal for DACL cleanup retry");
              }
              handle = pinnedHandle;
              if (!GetFileInformationByHandle(handle, out handleInfo)) {
                int byIdInfoErr = Marshal.GetLastWin32Error();
                throw new IOException("Failed to inspect File-ID pinned handle attributes on " + path + ": " + new Win32Exception(byIdInfoErr).Message, new Win32Exception(byIdInfoErr));
              }
            }
            if ((handleInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
              throw new IOException("Reparse point in sandbox grant");
            bool dir = (handleInfo.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            uint basicInfoSize = (uint)Marshal.SizeOf(typeof(FileBasicInfoData));
            for (int attempt = 0; attempt < 3; ++attempt) {
              List<byte[]> beforeUnrelatedAces = null;
              bool wroteNullDacl = false;
              bool occConflict = false;
              FileBasicInfoData beforeBasic;
              if (!GetFileInformationByHandleEx(handle, FileBasicInfo, out beforeBasic, basicInfoSize)) {
                int basicErr = Marshal.GetLastWin32Error();
                throw new IOException("Failed to read handle ChangeTime on " + path + ": " + new Win32Exception(basicErr).Message, new Win32Exception(basicErr));
              }
              IntPtr owner, group, oldDacl, sacl, sd;
              uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                out owner, out group, out oldDacl, out sacl, out sd);
              if (err != 0)
                throw new IOException("Failed to read DACL on " + path + ": " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
              try {
                ushort control; uint revision;
                bool beforeProtected = GetSecurityDescriptorControl(sd, out control, out revision) && (control & SE_DACL_PROTECTED) != 0;
                uint secInfo = DACL_SECURITY_INFORMATION | (beforeProtected ? PROTECTED_DACL_SECURITY_INFORMATION : 0u);
                if (!add && oldDacl == IntPtr.Zero) return;
                if (add && type == AccessControlType.Allow && oldDacl == IntPtr.Zero) return;
                bool currentlyPresent = HasExplicitSidAce(oldDacl, sidPtr, targetAceType);
                if (!add && !currentlyPresent) return;
                if (add && type == AccessControlType.Allow) {
                  var sidOnly = new List<IntPtr>(1);
                  sidOnly.Add(sidPtr);
                  if (DaclGrantsSidSet(oldDacl, dir, ExpandGenericFileRights(unchecked((uint)rights)), sidOnly, sidOnly)) {
                    return;
                  }
                }
                beforeUnrelatedAces = SnapshotUnrelatedAces(oldDacl, sidPtr, targetAceType);
                IntPtr localFreeAcl = IntPtr.Zero;
                IntPtr hGlobalAcl = IntPtr.Zero;
                try {
                  IntPtr writeAcl;
                  if (add) {
                    var ea = new ExplicitAccessW {
                      grfAccessPermissions = unchecked((uint)rights),
                      grfAccessMode = type == AccessControlType.Allow ? GRANT_ACCESS : DENY_ACCESS,
                      grfInheritance = dir ? (CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE) : NO_INHERITANCE,
                      Trustee = new TrusteeW {
                        pMultipleTrustee = IntPtr.Zero,
                        MultipleTrusteeOperation = 0,
                        TrusteeForm = TRUSTEE_IS_SID,
                        TrusteeType = TRUSTEE_IS_UNKNOWN,
                        ptstrName = sidPtr,
                      },
                    };
                    uint aclErr = SetEntriesInAclW(1, ref ea, oldDacl, out localFreeAcl);
                    if (aclErr != 0)
                      throw new IOException("Failed to update DACL via SetEntriesInAclW on " + path + ": " + new Win32Exception((int)aclErr).Message, new Win32Exception((int)aclErr));
                    writeAcl = localFreeAcl;
                  } else if (type == AccessControlType.Allow) {
                    var ea = new ExplicitAccessW {
                      grfAccessPermissions = 0,
                      grfAccessMode = REVOKE_ACCESS,
                      grfInheritance = NO_INHERITANCE,
                      Trustee = new TrusteeW {
                        pMultipleTrustee = IntPtr.Zero,
                        MultipleTrusteeOperation = 0,
                        TrusteeForm = TRUSTEE_IS_SID,
                        TrusteeType = TRUSTEE_IS_UNKNOWN,
                        ptstrName = sidPtr,
                      },
                    };
                    uint aclErr = SetEntriesInAclW(1, ref ea, oldDacl, out localFreeAcl);
                    if (aclErr != 0)
                      throw new IOException("Failed to revoke sandbox ACE via SetEntriesInAclW on " + path + ": " + new Win32Exception((int)aclErr).Message, new Win32Exception((int)aclErr));
                    DeleteExplicitSidAces(localFreeAcl, sidPtr, targetAceType);
                    writeAcl = localFreeAcl;
                  } else {
                    AclSizeInfo info;
                    if (!GetAclInformation(oldDacl, out info, (uint)Marshal.SizeOf(typeof(AclSizeInfo)), AclSizeInformation)) {
                      int e = Marshal.GetLastWin32Error();
                      throw new IOException("Failed to inspect DACL on " + path + ": " + new Win32Exception(e).Message, new Win32Exception(e));
                    }
                    int aclBytes = checked((int)(info.AclBytesInUse + info.AclBytesFree));
                    hGlobalAcl = Marshal.AllocHGlobal(aclBytes);
                    byte[] rawAcl = new byte[aclBytes];
                    Marshal.Copy(oldDacl, rawAcl, 0, aclBytes);
                    Marshal.Copy(rawAcl, 0, hGlobalAcl, aclBytes);
                    DeleteExplicitSidAces(hGlobalAcl, sidPtr, targetAceType);
                    writeAcl = hGlobalAcl;
                  }
                  if (!add && HasExplicitSidAce(writeAcl, sidPtr, targetAceType)) {
                    throw new IOException("Failed to remove invocation-specific sandbox ACE on " + path);
                  }
                  // OCC re-verification on the exact pinned handle right before
                  // SetSecurityInfo: if ChangeTime or the DACL snapshot changed
                  // concurrently (e.g. an admin ACL update), retry from fresh state.
                  FileBasicInfoData preWriteBasic;
                  if (!GetFileInformationByHandleEx(handle, FileBasicInfo, out preWriteBasic, basicInfoSize)) {
                    int preBasicErr = Marshal.GetLastWin32Error();
                    throw new IOException("Failed to re-verify handle ChangeTime on " + path + ": " + new Win32Exception(preBasicErr).Message, new Win32Exception(preBasicErr));
                  }
                  if (preWriteBasic.ChangeTime != beforeBasic.ChangeTime) {
                    occConflict = true;
                  } else {
                    IntPtr pOwner, pGroup, preWriteDacl, pSacl, preWriteSd;
                    uint pErr = GetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                      out pOwner, out pGroup, out preWriteDacl, out pSacl, out preWriteSd);
                    if (pErr != 0)
                      throw new IOException("Failed to re-verify DACL before write on " + path + ": " + new Win32Exception((int)pErr).Message, new Win32Exception((int)pErr));
                    try {
                      ushort preControl; uint preRev;
                      bool preProtected = GetSecurityDescriptorControl(preWriteSd, out preControl, out preRev) && (preControl & SE_DACL_PROTECTED) != 0;
                      bool preNullMismatch = (preWriteDacl == IntPtr.Zero) != (oldDacl == IntPtr.Zero);
                      bool prePresentMismatch = !preNullMismatch && HasExplicitSidAce(preWriteDacl, sidPtr, targetAceType) != currentlyPresent;
                      bool preAcesMismatch = !preNullMismatch && !DaclAcesExactMatch(beforeUnrelatedAces, SnapshotUnrelatedAces(preWriteDacl, sidPtr, targetAceType));
                      if (preProtected != beforeProtected || preNullMismatch || prePresentMismatch || preAcesMismatch) {
                        occConflict = true;
                      }
                    } finally {
                      if (preWriteSd != IntPtr.Zero) LocalFree(preWriteSd);
                    }
                  }
                  if (occConflict) continue;
                  // Preserve an original NULL DACL ("Everyone Full Control") on
                  // 1 -> 0 cleanup ONLY if no unrelated ACEs were added; never
                  // write an empty non-NULL ACL (which denies everyone!) instead.
                  if (!add && restoreNullDaclIfEmpty && beforeUnrelatedAces.Count == 0 && GetAclAceCount(writeAcl) == 0) {
                    wroteNullDacl = true;
                    uint setNullErr = SetSecurityInfo(handle, SE_FILE_OBJECT, secInfo,
                      IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
                    if (setNullErr != 0)
                      throw new IOException("Failed to restore original NULL DACL on " + path + ": " + new Win32Exception((int)setNullErr).Message, new Win32Exception((int)setNullErr));
                  } else {
                    uint setErr = SetSecurityInfo(handle, SE_FILE_OBJECT, secInfo,
                      IntPtr.Zero, IntPtr.Zero, writeAcl, IntPtr.Zero);
                    if (setErr != 0)
                      throw new IOException("Failed to write DACL on " + path + ": " + new Win32Exception((int)setErr).Message, new Win32Exception((int)setErr));
                  }
                } finally {
                  if (localFreeAcl != IntPtr.Zero) LocalFree(localFreeAcl);
                  if (hGlobalAcl != IntPtr.Zero) Marshal.FreeHGlobal(hGlobalAcl);
                }
              } finally {
                if (sd != IntPtr.Zero) LocalFree(sd);
              }
              IntPtr vOwner, vGroup, verifyDacl, vSacl, verifySd;
              uint vErr = GetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                out vOwner, out vGroup, out verifyDacl, out vSacl, out verifySd);
              if (vErr != 0)
                throw new IOException("Failed to verify DACL on " + path + ": " + new Win32Exception((int)vErr).Message, new Win32Exception((int)vErr));
              try {
                if (wroteNullDacl) {
                  if (verifyDacl == IntPtr.Zero || !HasExplicitSidAce(verifyDacl, sidPtr, targetAceType)) return;
                } else {
                  bool nowPresent = HasExplicitSidAce(verifyDacl, sidPtr, targetAceType);
                  if (add && type == AccessControlType.Deny && nowPresent) {
                    nowPresent = HasLeadingFullDeny(verifyDacl, sidPtr, dir);
                  }
                  List<byte[]> afterUnrelatedAces = SnapshotUnrelatedAces(verifyDacl, sidPtr, targetAceType);
                  if ((add ? nowPresent : !nowPresent) && AllUnrelatedAcesPreserved(beforeUnrelatedAces, afterUnrelatedAces)) return;
                }
              } finally {
                if (verifySd != IntPtr.Zero) LocalFree(verifySd);
              }
            }
            if (!add) throw new IOException("Failed to remove invocation-specific sandbox ACE on " + path);
            throw new IOException("Failed to apply invocation-specific sandbox ACE on " + path);
          } finally {
            if (handle != null) handle.Dispose();
          }
        } finally {
          Marshal.FreeHGlobal(sidPtr);
        }
      });
    }

    static string GetMandatoryLabelSddl(string path) {
      if (!Directory.Exists(path) && !File.Exists(path))
        throw new IOException("Workspace path missing for mandatory label inspection");
      if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
        throw new IOException("Reparse point in sandbox grant");
      IntPtr owner, group, dacl, sacl, sd;
      uint err = GetNamedSecurityInfoW(path, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION,
        out owner, out group, out dacl, out sacl, out sd);
      if (err != 0)
        throw new IOException("Failed to read workspace mandatory label: " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      try {
        if (sacl == IntPtr.Zero) return "";
        IntPtr strPtr; uint strLen;
        Check(ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, LABEL_SECURITY_INFORMATION, out strPtr, out strLen));
        try {
          if (strPtr == IntPtr.Zero) return "";
          string sddl = Marshal.PtrToStringUni(strPtr);
          return sddl != null ? sddl : "";
        } finally {
          if (strPtr != IntPtr.Zero) LocalFree(strPtr);
        }
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    // Read the live Mandatory Integrity Label SDDL directly from an already-
    // pinned SafeFileHandle (opened with READ_CONTROL) via GetSecurityInfo.
    static string ReadMandatoryLabelSddlFromPinnedHandle(SafeFileHandle handle, string contextLabel) {
      string label = !String.IsNullOrEmpty(contextLabel) ? contextLabel : "<pinned-handle>";
      IntPtr owner, group, dacl, sacl, sd;
      uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION,
        out owner, out group, out dacl, out sacl, out sd);
      if (err != 0) {
        if (err == 5)
          throw new UnauthorizedAccessException("Access denied reading workspace mandatory label from pinned handle on " + label);
        throw new IOException("Failed to read workspace mandatory label from pinned handle on " + label + ": " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      }
      try {
        if (sacl == IntPtr.Zero) return "";
        IntPtr strPtr; uint strLen;
        Check(ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, LABEL_SECURITY_INFORMATION, out strPtr, out strLen));
        try {
          if (strPtr == IntPtr.Zero) return "";
          string sddl = Marshal.PtrToStringUni(strPtr);
          return sddl != null ? sddl : "";
        } finally {
          if (strPtr != IntPtr.Zero) LocalFree(strPtr);
        }
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    // Open ONE SINGLE pinned non-reparse handle (FILE_FLAG_BACKUP_SEMANTICS |
    // FILE_FLAG_OPEN_REPARSE_POINT), verify HandleMatchesExpectedFileIdentity on
    // THAT EXACT handle, and read LABEL_SECURITY_INFORMATION from THAT SAME handle
    // via GetSecurityInfo so a concurrent path swap can never persist
    // { FileId: A, OriginalLabelSddl: label-of-B }.
    static string GetMandatoryLabelSddlPinned(string path, string expectedFileId) {
      if (String.IsNullOrEmpty(path))
        throw new IOException("Workspace path missing for pinned mandatory label inspection");
      if (String.IsNullOrEmpty(expectedFileId))
        throw new IOException("Refusing to read pinned mandatory label without a verified NTFS File-ID: " + path);
      using (SafeFileHandle handle = CreateFileW(
        path,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero)) {
        if (handle.IsInvalid) {
          int openErr = Marshal.GetLastWin32Error();
          if (openErr == 5)
            throw new UnauthorizedAccessException("Access denied opening pinned handle for mandatory label inspection on " + path);
          throw new IOException("Failed to open pinned handle for mandatory label inspection on " + path + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
        }
        ByHandleFileInformation info;
        if (!GetFileInformationByHandle(handle, out info)) {
          int infoErr = Marshal.GetLastWin32Error();
          if (infoErr == 5)
            throw new UnauthorizedAccessException("Access denied inspecting pinned handle File-ID for mandatory label on " + path);
          throw new IOException("Failed to inspect pinned handle File-ID for mandatory label on " + path + ": " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
        }
        if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
          throw new IOException("Reparse point in sandbox grant");
        if (!HandleMatchesExpectedFileIdentity(handle, info, expectedFileId))
          throw new IOException("Workspace File-ID changed during pinned mandatory label capture on " + path);
        IntPtr owner, group, dacl, sacl, sd;
        uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION,
          out owner, out group, out dacl, out sacl, out sd);
        if (err != 0) {
          if (err == 5)
            throw new UnauthorizedAccessException("Access denied reading workspace mandatory label from pinned handle on " + path);
          throw new IOException("Failed to read workspace mandatory label from pinned handle on " + path + ": " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
        }
        try {
          if (sacl == IntPtr.Zero) return "";
          IntPtr strPtr; uint strLen;
          Check(ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, LABEL_SECURITY_INFORMATION, out strPtr, out strLen));
          try {
            if (strPtr == IntPtr.Zero) return "";
            string sddl = Marshal.PtrToStringUni(strPtr);
            return sddl != null ? sddl : "";
          } finally {
            if (strPtr != IntPtr.Zero) LocalFree(strPtr);
          }
        } finally {
          if (sd != IntPtr.Zero) LocalFree(sd);
        }
      }
    }

    // A Low Integrity (S-1-16-4096) restricted token cannot write to a Medium
    // integrity NTFS workspace under Windows MIC even when the DACL grants
    // Modify. Apply a Low Integrity SYSTEM_MANDATORY_LABEL_ACE only to the
    // writable workspace (leaving outside/denied paths at Medium integrity) and
    // restore the original label on release or crash recovery.
    static void SetLowIntegrityLabel(string path, string expectedFileId) {
      if (String.IsNullOrEmpty(path))
        throw new IOException("Workspace directory missing for Low Integrity mandatory label");
      if (String.IsNullOrEmpty(expectedFileId))
        throw new IOException("Refusing to apply Low Integrity mandatory label without a verified NTFS File-ID: " + path);
      string livePathHash = PathStateHash(path);
      string expectedPathHash = Sha256Hex(expectedFileId);
      if (!String.Equals(livePathHash, expectedPathHash, StringComparison.OrdinalIgnoreCase))
        throw new IOException("Refusing to apply Low Integrity mandatory label: live path NTFS File-ID mismatch on " + path);
      string pathHash = expectedPathHash;
      Serialized("Path-" + pathHash, delegate {
        using (SafeFileHandle handle = CreateFileW(
          path,
          READ_CONTROL | WRITE_OWNER | FILE_READ_ATTRIBUTES,
          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
          IntPtr.Zero,
          OPEN_EXISTING,
          FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
          IntPtr.Zero)) {
          if (handle.IsInvalid) {
            int openErr = Marshal.GetLastWin32Error();
            if (openErr == 5)
              throw new UnauthorizedAccessException("Access denied opening pinned handle for Low Integrity mandatory label on " + path);
            throw new IOException("Failed to open pinned handle for Low Integrity mandatory label on " + path + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
          }
          ByHandleFileInformation info;
          if (!GetFileInformationByHandle(handle, out info)) {
            int infoErr = Marshal.GetLastWin32Error();
            if (infoErr == 5)
              throw new UnauthorizedAccessException("Access denied inspecting pinned handle NTFS File-ID on " + path);
            throw new IOException("Failed to inspect pinned handle NTFS File-ID before applying Low Integrity mandatory label on " + path + ": " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
          }
          if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
            throw new IOException("Reparse point in sandbox grant");
          if ((info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
            throw new IOException("Workspace path is not a directory for Low Integrity mandatory label: " + path);
          if (!HandleMatchesExpectedFileIdentity(handle, info, expectedFileId))
            throw new IOException("Refusing to apply Low Integrity mandatory label: pinned handle File-ID mismatch on " + path);
          var low = new SecurityIdentifier("S-1-16-4096");
          byte[] sidBytes = new byte[low.BinaryLength];
          low.GetBinaryForm(sidBytes, 0);
          int aclSize = ((16 + sidBytes.Length + 3) & ~3);
          IntPtr sidPtr = Marshal.AllocHGlobal(sidBytes.Length);
          IntPtr aclPtr = Marshal.AllocHGlobal(aclSize);
          try {
            Marshal.Copy(sidBytes, 0, sidPtr, sidBytes.Length);
            if (!InitializeAcl(aclPtr, (uint)aclSize, ACL_REVISION)) {
              int e = Marshal.GetLastWin32Error();
              throw new IOException("Failed to initialize Low Integrity mandatory label ACL: " + new Win32Exception(e).Message, new Win32Exception(e));
            }
            if (!AddMandatoryAce(aclPtr, ACL_REVISION, CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE, SYSTEM_MANDATORY_LABEL_NO_WRITE_UP, sidPtr)) {
              int e = Marshal.GetLastWin32Error();
              throw new IOException("Failed to build Low Integrity SYSTEM_MANDATORY_LABEL_ACE: " + new Win32Exception(e).Message, new Win32Exception(e));
            }
            uint err = SetSecurityInfo(handle, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION,
              IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, aclPtr);
            if (err != 0) {
              if (err == 5)
                throw new UnauthorizedAccessException("Access denied applying Low Integrity mandatory label (S-1-16-4096) to workspace: " + path);
              throw new IOException("Failed to apply Low Integrity mandatory label (S-1-16-4096) to workspace: " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
            }
          } finally {
            Marshal.FreeHGlobal(aclPtr);
            Marshal.FreeHGlobal(sidPtr);
          }
        }
      });
    }

    static string TryGetHandleFileSystemName(SafeFileHandle handle) {
      if (handle == null || handle.IsInvalid) return null;
      uint serial, maxComp, fsFlags;
      var fsName = new StringBuilder(64);
      if (!GetVolumeInformationByHandleW(handle, null, 0, out serial, out maxComp, out fsFlags, fsName, (uint)fsName.Capacity)) {
        return null;
      }
      return fsName.ToString();
    }

    // Strict volume filesystem lookup used during File-ID capture and identity
    // verification: an indeterminate filesystem type (GetVolumeInformationByHandleW
    // failure or empty name) MUST fail closed instead of silently returning ""/null
    // and skipping confirmed-NTFS legacy 64-bit coordination or ReFS enforcement!
    static string GetHandleFileSystemNameStrict(SafeFileHandle handle, string contextPath) {
      string label = !String.IsNullOrEmpty(contextPath) ? contextPath : "<unknown>";
      if (handle == null || handle.IsInvalid) {
        throw new IOException("Cannot determine volume filesystem type from invalid handle on " + label);
      }
      uint serial, maxComp, fsFlags;
      var fsName = new StringBuilder(64);
      if (!GetVolumeInformationByHandleW(handle, null, 0, out serial, out maxComp, out fsFlags, fsName, (uint)fsName.Capacity)) {
        int err = Marshal.GetLastWin32Error();
        if (err == 5)
          throw new UnauthorizedAccessException("Access denied querying volume filesystem type on " + label);
        throw new IOException("Failed to determine volume filesystem type on " + label + ": " + new Win32Exception(err).Message, new Win32Exception(err));
      }
      string name = fsName.ToString();
      if (String.IsNullOrEmpty(name)) {
        throw new IOException("Indeterminate empty volume filesystem type on " + label);
      }
      return name;
    }

    static bool IsRefsFileSystem(string fsName) {
      return !String.IsNullOrEmpty(fsName) &&
        String.Equals(fsName, "ReFS", StringComparison.OrdinalIgnoreCase);
    }

    static bool IsNtfsFileSystem(string fsName) {
      return !String.IsNullOrEmpty(fsName) &&
        String.Equals(fsName, "NTFS", StringComparison.OrdinalIgnoreCase);
    }

    static string FormatExtendedFileIdentity(FILE_ID_INFO idInfo) {
      if (idInfo.FileIdLow == 0 && idInfo.FileIdHigh == 0) return null;
      return "FID128:" +
        idInfo.VolumeSerialNumber.ToString("x16", CultureInfo.InvariantCulture) + ":" +
        idInfo.FileIdHigh.ToString("x16", CultureInfo.InvariantCulture) + ":" +
        idInfo.FileIdLow.ToString("x16", CultureInfo.InvariantCulture);
    }

    static bool ParseExtendedFileIdentity(string fileId, out ulong volumeSerial64, out ulong fileIdHigh, out ulong fileIdLow) {
      volumeSerial64 = 0;
      fileIdHigh = 0;
      fileIdLow = 0;
      if (String.IsNullOrEmpty(fileId) || !fileId.StartsWith("FID128:", StringComparison.Ordinal)) return false;
      string[] parts = fileId.Split(':');
      if (parts.Length != 4) return false;
      if (parts[1].Length != 16 || parts[2].Length != 16 || parts[3].Length != 16) return false;
      if (!ulong.TryParse(parts[1], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out volumeSerial64)) return false;
      if (!ulong.TryParse(parts[2], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out fileIdHigh)) return false;
      if (!ulong.TryParse(parts[3], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out fileIdLow)) return false;
      return !(fileIdHigh == 0 && fileIdLow == 0);
    }

    static string FormatNtfsFileIdentity(ByHandleFileInformation info) {
      if (info.FileIndexHigh == 0u && info.FileIndexLow == 0u) return null;
      return "FID:" +
        info.VolumeSerialNumber.ToString("x8", CultureInfo.InvariantCulture) + ":" +
        info.FileIndexHigh.ToString("x8", CultureInfo.InvariantCulture) + ":" +
        info.FileIndexLow.ToString("x8", CultureInfo.InvariantCulture);
    }

    static bool ParseNtfsFileIdentity(string fileId, out uint volumeSerial, out uint indexHigh, out uint indexLow) {
      volumeSerial = 0;
      indexHigh = 0;
      indexLow = 0;
      if (String.IsNullOrEmpty(fileId) || !fileId.StartsWith("FID:", StringComparison.Ordinal)) return false;
      string[] parts = fileId.Split(':');
      if (parts.Length != 4) return false;
      if (!uint.TryParse(parts[1], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out volumeSerial)) return false;
      if (!uint.TryParse(parts[2], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out indexHigh)) return false;
      if (!uint.TryParse(parts[3], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out indexLow)) return false;
      return (indexHigh != 0u || indexLow != 0u);
    }

    // Verify a live non-reparse handle against expectedFileId:
    // - 128-bit FID128: uses GetFileInformationByHandleEx(FileIdInfo = 18) on both NTFS and ReFS.
    // - Legacy 64-bit FID: is accepted ONLY on confirmed "NTFS" volumes (STRICTLY REJECTED on ReFS!).
    static bool HandleMatchesExpectedFileIdentity(SafeFileHandle handle, ByHandleFileInformation info, string expectedFileId) {
      if (handle == null || handle.IsInvalid || String.IsNullOrEmpty(expectedFileId)) return false;
      if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return false;
      if (expectedFileId.StartsWith("FID128:", StringComparison.Ordinal)) {
        FILE_ID_INFO idInfo;
        if (!GetFileInformationByHandleEx(handle, FileIdInfoClass, out idInfo, (uint)Marshal.SizeOf(typeof(FILE_ID_INFO)))) {
          int err = Marshal.GetLastWin32Error();
          if (IsDefinitiveMissingPathError(err) || IsUnsupportedFileIdError(err)) return false;
          if (err == 5)
            throw new UnauthorizedAccessException("Access denied reading 128-bit File-ID from pinned handle");
          throw new IOException("Transient error reading 128-bit File-ID from pinned handle: " + new Win32Exception(err).Message, new Win32Exception(err));
        }
        string actual128 = FormatExtendedFileIdentity(idInfo);
        return !String.IsNullOrEmpty(actual128) && String.Equals(actual128, expectedFileId, StringComparison.Ordinal);
      }
      if (expectedFileId.StartsWith("FID:", StringComparison.Ordinal)) {
        string fsName = GetHandleFileSystemNameStrict(handle, expectedFileId);
        if (!IsNtfsFileSystem(fsName)) return false;
        string actual64 = FormatNtfsFileIdentity(info);
        return !String.IsNullOrEmpty(actual64) && String.Equals(actual64, expectedFileId, StringComparison.Ordinal);
      }
      return false;
    }

    // Capture a handle's SINGLE canonical per-filesystem File-ID (DSH R16 #12 & #14):
    // - Indeterminate filesystem type (GetVolumeInformationByHandleW failure) ALWAYS throws fail-closed!
    // - On confirmed "NTFS": ALWAYS use the 64-bit NTFS File Reference Number (FID:<vol32>:<hi>:<lo>,
    //   100% unique on NTFS per Microsoft docs) as the SINGLE canonical primary state key so old and
    //   new binaries share ONE state-<fid64>.json file in BOTH old->new and new->old orders with ZERO
    //   dual-file mirror-write failure window!
    // - On confirmed "ReFS": STRICTLY REQUIRE 128-bit FILE_ID_INFO (FID128:<vol64>:<hi>:<lo>, NEVER 64-bit!).
    static string TryGetFileIdentityFromHandle(SafeFileHandle handle, ByHandleFileInformation info, string contextPath) {
      string fsName = GetHandleFileSystemNameStrict(handle, contextPath);
      if (IsNtfsFileSystem(fsName)) {
        return FormatNtfsFileIdentity(info);
      }
      FILE_ID_INFO idInfo;
      if (GetFileInformationByHandleEx(handle, FileIdInfoClass, out idInfo, (uint)Marshal.SizeOf(typeof(FILE_ID_INFO)))) {
        string fid128 = FormatExtendedFileIdentity(idInfo);
        if (!String.IsNullOrEmpty(fid128)) return fid128;
        return null;
      } else {
        int idErr = Marshal.GetLastWin32Error();
        if (IsRefsFileSystem(fsName)) {
          if (IsDefinitiveMissingPathError(idErr) || IsUnsupportedFileIdError(idErr)) return null;
          if (idErr == 5)
            throw new UnauthorizedAccessException("Access denied reading 128-bit ReFS File-ID on " + contextPath);
          throw new IOException("Transient error reading 128-bit ReFS File-ID on " + contextPath + ": " + new Win32Exception(idErr).Message, new Win32Exception(idErr));
        }
        if (idErr == 5)
          throw new UnauthorizedAccessException("Access denied reading 128-bit File-ID on " + contextPath);
        if (!IsDefinitiveMissingPathError(idErr) && !IsUnsupportedFileIdError(idErr))
          throw new IOException("Transient error reading 128-bit File-ID on " + contextPath + ": " + new Win32Exception(idErr).Message, new Win32Exception(idErr));
      }
      return null;
    }

    static string ResolveVolumePathName(string referencePath) {
      if (String.IsNullOrEmpty(referencePath)) return null;
      string probe = NormalizedExactPath(referencePath);
      int bufLen = Math.Max(probe.Length + 64, 1024);
      while (!String.IsNullOrEmpty(probe)) {
        var volBuf = new StringBuilder(bufLen);
        if (GetVolumePathNameW(probe, volBuf, (uint)volBuf.Capacity)) {
          string vol = volBuf.ToString();
          if (!String.IsNullOrEmpty(vol)) return vol;
        }
        int err = Marshal.GetLastWin32Error();
        if (err == 122 && bufLen < 32768) {
          bufLen *= 2;
          continue;
        }
        if (err == 2 || err == 3) {
          string parent = Path.GetDirectoryName(probe);
          if (String.IsNullOrEmpty(parent) || String.Equals(parent, probe, StringComparison.Ordinal)) {
            return null;
          }
          probe = parent;
          continue;
        }
        if (err == 123 || err == 87 || err == 21 || err == 15) {
          return null;
        }
        if (err == 5) return null;
        return null;
      }
      return null;
    }

    static string NormalizeVolumeRootPath(string volumePath) {
      if (String.IsNullOrEmpty(volumePath)) return null;
      string trimmed = volumePath.Trim();
      if (trimmed.Length == 0) return null;
      if (!trimmed.EndsWith("\\", StringComparison.Ordinal)) {
        trimmed = trimmed + "\\";
      }
      return trimmed;
    }

    // Canonicalize a mounted volume path (e.g. "C:\" or "D:\mnt\" or "\\?\Volume{...}\")
    // to its canonical volume GUID root ("\\?\Volume{...}\") via GetVolumeNameForVolumeMountPointW
    // so a drive-letter hint from referencePath and its matching FindFirstVolumeW/FindNextVolumeW
    // GUID root are deduplicated as ONE distinct mounted volume.
    static string TryCanonicalVolumeGuidRoot(string volumePath) {
      string normalized = NormalizeVolumeRootPath(volumePath);
      if (String.IsNullOrEmpty(normalized)) return null;
      string volumeGuidPrefix = @"\\?\Volume" + (char)0x7b;
      if (normalized.StartsWith(volumeGuidPrefix, StringComparison.OrdinalIgnoreCase)) {
        return normalized;
      }
      var guidBuf = new StringBuilder(128);
      if (GetVolumeNameForVolumeMountPointW(normalized, guidBuf, (uint)guidBuf.Capacity)) {
        string guidPath = NormalizeVolumeRootPath(guidBuf.ToString());
        if (!String.IsNullOrEmpty(guidPath)) return guidPath;
      }
      if (normalized.StartsWith(@"\\?\", StringComparison.Ordinal) &&
          normalized.Length >= 7 && normalized[5] == ':') {
        guidBuf.Length = 0;
        if (GetVolumeNameForVolumeMountPointW(normalized.Substring(4), guidBuf, (uint)guidBuf.Capacity)) {
          string guidPath = NormalizeVolumeRootPath(guidBuf.ToString());
          if (!String.IsNullOrEmpty(guidPath)) return guidPath;
        }
      }
      return null;
    }

    // Live self-probe proving OpenFileById + FILE_ID_DESCRIPTOR marshaling work
    // on volumeHandle using volumeHandle's own complete live File-ID (NEVER a
    // hardcoded 0x5!) and the EXACT same FILE_ID_TYPE as the target lookup.
    static bool TryVerifyNtfsVolumeSelfProbe(
      SafeFileHandle volumeHandle,
      string volumeLabel,
      bool isExtended,
      ByHandleFileInformation volInfo,
      FILE_ID_INFO volFid128) {
      if (volumeHandle == null || volumeHandle.IsInvalid) return false;
      FILE_ID_DESCRIPTOR selfDesc;
      if (isExtended) {
        if (volFid128.FileIdLow == 0UL && volFid128.FileIdHigh == 0UL) return false;
        selfDesc = new FILE_ID_DESCRIPTOR {
          dwSize = (uint)Marshal.SizeOf(typeof(FILE_ID_DESCRIPTOR)),
          Type = FILE_ID_TYPE_EXTENDED_FILE_ID,
          ExtendedFileIdLow = volFid128.FileIdLow,
          ExtendedFileIdHigh = volFid128.FileIdHigh,
        };
      } else {
        if (volInfo.FileIndexHigh == 0u && volInfo.FileIndexLow == 0u) return false;
        selfDesc = new FILE_ID_DESCRIPTOR {
          dwSize = (uint)Marshal.SizeOf(typeof(FILE_ID_DESCRIPTOR)),
          Type = FILE_ID_TYPE_FILE_ID,
          FileId = unchecked((long)((((ulong)volInfo.FileIndexHigh) << 32) | (ulong)volInfo.FileIndexLow)),
        };
      }
      SafeFileHandle probeHandle = OpenFileById(
        volumeHandle,
        ref selfDesc,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
      if (probeHandle.IsInvalid) {
        probeHandle.Dispose();
        return false;
      }
      using (probeHandle) {
        if (isExtended) {
          FILE_ID_INFO probeFid128;
          if (!GetFileInformationByHandleEx(probeHandle, FileIdInfoClass, out probeFid128, (uint)Marshal.SizeOf(typeof(FILE_ID_INFO)))) {
            return false;
          }
          return probeFid128.VolumeSerialNumber == volFid128.VolumeSerialNumber &&
                 probeFid128.FileIdHigh == volFid128.FileIdHigh &&
                 probeFid128.FileIdLow == volFid128.FileIdLow;
        }
        ByHandleFileInformation probeInfo;
        if (!GetFileInformationByHandle(probeHandle, out probeInfo)) {
          return false;
        }
        return probeInfo.VolumeSerialNumber == volInfo.VolumeSerialNumber &&
               probeInfo.FileIndexHigh == volInfo.FileIndexHigh &&
               probeInfo.FileIndexLow == volInfo.FileIndexLow;
      }
    }

    // Positive volume filesystem lookup distinguishing proven filesystem names
    // from Win32 failures so unidentified volumes never look non-matching.
    static bool TryGetHandleFileSystemNameWithError(SafeFileHandle handle, out string fsName, out int win32Error) {
      fsName = null;
      win32Error = 0;
      if (handle == null || handle.IsInvalid) {
        win32Error = 6; // ERROR_INVALID_HANDLE
        return false;
      }
      uint serial, maxComp, fsFlags;
      var buf = new StringBuilder(64);
      if (!GetVolumeInformationByHandleW(handle, null, 0, out serial, out maxComp, out fsFlags, buf, (uint)buf.Capacity)) {
        win32Error = Marshal.GetLastWin32Error();
        return false;
      }
      fsName = buf.ToString();
      if (String.IsNullOrEmpty(fsName)) {
        win32Error = 87;
        return false;
      }
      return true;
    }

    sealed class ByIdVolumeProbeState {
      public int DistinctMatchingMountedVolumes;
      public SafeFileHandle FoundHandle;
      public bool SawConfirmedDeleted;
      public bool SawGuardedNtfsDeleted;
      public bool SawInconclusiveOpen;
      public bool SawBlockedReparse;
      public bool SawUnexpectedTarget;
      public bool SawAccessDenied;
    }

    static bool TryProbeMountedVolumeForFileId(
      string candidatePath,
      string volumeLabel,
      string expectedFileId,
      bool isExtended,
      ulong volSerial64,
      uint volumeSerial,
      ulong extHigh,
      ulong extLow,
      uint indexHigh,
      uint indexLow,
      uint desiredAccess,
      ByIdVolumeProbeState probeState) {
      if (String.IsNullOrEmpty(candidatePath)) return false;
      uint expectedLow32 = unchecked((uint)(volSerial64 & 0xFFFFFFFFUL));
      SafeFileHandle vh = CreateFileW(
        candidatePath,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        IntPtr.Zero);
      if (vh.IsInvalid) {
        int vhErr = Marshal.GetLastWin32Error();
        vh.Dispose();
        uint serial, maxComp, fsFlags;
        var fsName = new StringBuilder(64);
        if (GetVolumeInformationW(candidatePath, null, 0, out serial, out maxComp, out fsFlags, fsName, (uint)fsName.Capacity)) {
          string fsStr = fsName.ToString();
          if (String.IsNullOrEmpty(fsStr)) {
            if (vhErr == 5) probeState.SawAccessDenied = true;
            else probeState.SawInconclusiveOpen = true;
            return false;
          }
          if (isExtended) {
            // Only skip when filesystem + serial are positively read and proven non-matching.
            if (!IsNtfsFileSystem(fsStr) && !IsRefsFileSystem(fsStr)) return false;
            if (serial != expectedLow32) return false;
          } else {
            if (!IsNtfsFileSystem(fsStr)) return false;
            if (serial != volumeSerial) return false;
          }
          if (vhErr == 5) probeState.SawAccessDenied = true;
          else probeState.SawInconclusiveOpen = true;
          return false;
        }
        int volInfoErr = Marshal.GetLastWin32Error();
        if (vhErr == 5 || volInfoErr == 5) {
          probeState.SawAccessDenied = true;
        } else {
          probeState.SawInconclusiveOpen = true;
        }
        return false;
      }
      using (vh) {
        string volFsName;
        int fsErr;
        if (!TryGetHandleFileSystemNameWithError(vh, out volFsName, out fsErr)) {
          if (fsErr == 5) probeState.SawAccessDenied = true;
          else probeState.SawInconclusiveOpen = true;
          return false;
        }
        ByHandleFileInformation volInfo = new ByHandleFileInformation();
        FILE_ID_INFO volFid128 = new FILE_ID_INFO();
        if (isExtended) {
          if (!IsNtfsFileSystem(volFsName) && !IsRefsFileSystem(volFsName)) {
            return false;
          }
          if (!GetFileInformationByHandleEx(vh, FileIdInfoClass, out volFid128, (uint)Marshal.SizeOf(typeof(FILE_ID_INFO)))) {
            int vFidErr = Marshal.GetLastWin32Error();
            if (vFidErr == 5) probeState.SawAccessDenied = true;
            else probeState.SawInconclusiveOpen = true;
            return false;
          }
          if (volFid128.VolumeSerialNumber != volSerial64) {
            return false;
          }
        } else {
          if (!IsNtfsFileSystem(volFsName)) {
            return false;
          }
          if (!GetFileInformationByHandle(vh, out volInfo)) {
            int vInfoErr = Marshal.GetLastWin32Error();
            if (vInfoErr == 5) probeState.SawAccessDenied = true;
            else probeState.SawInconclusiveOpen = true;
            return false;
          }
          if (volInfo.VolumeSerialNumber != volumeSerial) {
            return false;
          }
        }
        probeState.DistinctMatchingMountedVolumes++;
        FILE_ID_DESCRIPTOR descriptor;
        if (isExtended) {
          descriptor = new FILE_ID_DESCRIPTOR {
            dwSize = (uint)Marshal.SizeOf(typeof(FILE_ID_DESCRIPTOR)),
            Type = FILE_ID_TYPE_EXTENDED_FILE_ID,
            ExtendedFileIdLow = extLow,
            ExtendedFileIdHigh = extHigh,
          };
        } else {
          descriptor = new FILE_ID_DESCRIPTOR {
            dwSize = (uint)Marshal.SizeOf(typeof(FILE_ID_DESCRIPTOR)),
            Type = FILE_ID_TYPE_FILE_ID,
            FileId = unchecked((long)((((ulong)indexHigh) << 32) | (ulong)indexLow)),
          };
        }
        SafeFileHandle targetHandle = OpenFileById(
          vh,
          ref descriptor,
          desiredAccess,
          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
          IntPtr.Zero,
          FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
        if (targetHandle.IsInvalid) {
          int openErr = Marshal.GetLastWin32Error();
          targetHandle.Dispose();
          if (openErr == 2 || openErr == 3) {
            probeState.SawConfirmedDeleted = true;
            return false;
          }
          if (openErr == 1 || openErr == 50) {
            probeState.SawInconclusiveOpen = true;
            return false;
          }
          if (openErr == 5) {
            probeState.SawAccessDenied = true;
            return false;
          }
          if (openErr == 87) {
            // Empirically validated NTFS-only compatibility policy: on Windows
            // Server 2025 NTFS, OpenFileById returns ERROR_ACCESS_DENIED (5)
            // for delete-pending objects and ERROR_INVALID_PARAMETER (87) for
            // deleted objects. We NEVER retire ReFS or non-NTFS volumes on 87,
            // and on confirmed NTFS we require: (1) non-zero File-ID already
            // enforced by parser, (2) live self-probe of the volume root's own
            // complete File-ID, (3) FILE_READ_ATTRIBUTES retry when desiredAccess
            // differs, and (4) full mounted-volume enumeration proving
            // distinctMatchingMountedVolumes == 1.
            if (!IsNtfsFileSystem(volFsName)) {
              probeState.SawInconclusiveOpen = true;
              return false;
            }
            if (!TryVerifyNtfsVolumeSelfProbe(vh, volumeLabel, isExtended, volInfo, volFid128)) {
              probeState.SawInconclusiveOpen = true;
              return false;
            }
            if (desiredAccess != FILE_READ_ATTRIBUTES) {
              SafeFileHandle attrHandle = OpenFileById(
                vh,
                ref descriptor,
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                IntPtr.Zero,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
              if (!attrHandle.IsInvalid) {
                attrHandle.Dispose();
                probeState.SawInconclusiveOpen = true;
                return false;
              }
              int attrErr = Marshal.GetLastWin32Error();
              attrHandle.Dispose();
              if (attrErr == 5) {
                throw new UnauthorizedAccessException("Access denied verifying File-ID " + expectedFileId + " with FILE_READ_ATTRIBUTES on " + volumeLabel);
              }
              if (attrErr == 2 || attrErr == 3) {
                probeState.SawConfirmedDeleted = true;
                return false;
              }
              if (attrErr == 87) {
                probeState.SawGuardedNtfsDeleted = true;
                return false;
              }
              throw new IOException("Failed to verify File-ID " + expectedFileId + " with FILE_READ_ATTRIBUTES on " + volumeLabel + ": " + new Win32Exception(attrErr).Message, new Win32Exception(attrErr));
            }
            probeState.SawGuardedNtfsDeleted = true;
            return false;
          }
          throw new IOException("Failed to open directory by File-ID " + expectedFileId + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
        }
        ByHandleFileInformation targetInfo;
        if (!GetFileInformationByHandle(targetHandle, out targetInfo)) {
          int infoErr = Marshal.GetLastWin32Error();
          targetHandle.Dispose();
          if (infoErr == 5) {
            probeState.SawAccessDenied = true;
            return false;
          }
          if (infoErr == 2 || infoErr == 3 || IsUnsupportedFileIdError(infoErr)) {
            probeState.SawInconclusiveOpen = true;
            return false;
          }
          throw new IOException("Failed to verify File-ID on pinned handle " + expectedFileId + ": " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
        }
        if ((targetInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
          targetHandle.Dispose();
          probeState.SawBlockedReparse = true;
          return false;
        }
        bool identityMatched;
        try {
          identityMatched = HandleMatchesExpectedFileIdentity(targetHandle, targetInfo, expectedFileId);
        } catch {
          targetHandle.Dispose();
          throw;
        }
        if (!identityMatched) {
          targetHandle.Dispose();
          probeState.SawUnexpectedTarget = true;
          return false;
        }
        // Hold at most one candidate SafeFileHandle until FULL volume enumeration
        // finishes proving DistinctMatchingMountedVolumes == 1 with zero conflicts.
        if (probeState.FoundHandle == null) {
          probeState.FoundHandle = targetHandle;
        } else {
          targetHandle.Dispose();
          probeState.SawInconclusiveOpen = true;
        }
        return true;
      }
    }

    // Open an existing directory directly by its immutable File-ID (128-bit
    // FID128: via ExtendedFileIdType = 2 on NTFS & ReFS, or legacy 64-bit FID:
    // strictly on confirmed "NTFS" volumes via FileIdType = 0) using FULL
    // mounted-volume enumeration (deduplicated by canonical volume GUID root).
    // Always finishes full mounted-volume enumeration before returning Found OR
    // ConfirmedDeletedOnMatchingVolume, enforcing strict precedence:
    //   BlockedReparse > UnexpectedTarget > UnauthorizedAccessException >
    //   Inconclusive (VolumeUnavailable) > Found (only if DistinctMatchingMountedVolumes == 1) >
    //   ConfirmedDeletedOnMatchingVolume (only if DistinctMatchingMountedVolumes == 1).
    static bool OpenHandleByNtfsFileId(string referencePath, string expectedFileId, uint desiredAccess, out SafeFileHandle pinnedHandle, out ByIdOpenStatus status) {
      pinnedHandle = null;
      status = ByIdOpenStatus.VolumeUnavailable;
      ulong volSerial64, extHigh, extLow;
      bool isExtended = ParseExtendedFileIdentity(expectedFileId, out volSerial64, out extHigh, out extLow);
      uint volumeSerial = 0, indexHigh = 0, indexLow = 0;
      if (!isExtended && !ParseNtfsFileIdentity(expectedFileId, out volumeSerial, out indexHigh, out indexLow)) {
        status = ByIdOpenStatus.VolumeUnavailable;
        return false;
      }
      var probeState = new ByIdVolumeProbeState();
      var visitedVolumeRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

      try {
        // Fast-path volume hint from referencePath, opened DIRECTLY by its
        // canonical volume GUID root (NEVER the mutable drive-letter path!) so
        // drive-letter reassignment between GetVolumeNameForVolumeMountPointW
        // and CreateFileW can never probe volume B while marking volume A visited.
        string fastVolPath = ResolveVolumePathName(referencePath);
        string canonicalFastGuid = TryCanonicalVolumeGuidRoot(fastVolPath);
        if (!String.IsNullOrEmpty(canonicalFastGuid)) {
          visitedVolumeRoots.Add(canonicalFastGuid);
          TryProbeMountedVolumeForFileId(
            canonicalFastGuid, canonicalFastGuid, expectedFileId, isExtended,
            volSerial64, volumeSerial, extHigh, extLow, indexHigh, indexLow,
            desiredAccess, probeState);
        }

        // Full mounted-volume enumeration visiting EVERY remaining mounted volume
        // via FindFirstVolumeW / FindNextVolumeW / FindVolumeClose so duplicate
        // volume serials and unidentified volumes fail closed for BOTH Found and
        // ConfirmedDeletedOnMatchingVolume.
        var volBuf = new StringBuilder(1024);
        IntPtr findHandle = FindFirstVolumeW(volBuf, (uint)volBuf.Capacity);
        if (findHandle == IntPtr.Zero || findHandle == new IntPtr(-1)) {
          int firstErr = Marshal.GetLastWin32Error();
          if (firstErr != 18) {
            if (firstErr == 5) {
              throw new UnauthorizedAccessException("Access denied enumerating mounted volumes: " + new Win32Exception(firstErr).Message);
            }
            throw new IOException("Failed to enumerate mounted volumes via FindFirstVolumeW: " + new Win32Exception(firstErr).Message, new Win32Exception(firstErr));
          }
        } else {
          try {
            while (true) {
              string volGuidPath = NormalizeVolumeRootPath(volBuf.ToString());
              if (!String.IsNullOrEmpty(volGuidPath) && visitedVolumeRoots.Add(volGuidPath)) {
                TryProbeMountedVolumeForFileId(
                  volGuidPath, volGuidPath, expectedFileId, isExtended,
                  volSerial64, volumeSerial, extHigh, extLow, indexHigh, indexLow,
                  desiredAccess, probeState);
              }
              volBuf.Length = 0;
              if (!FindNextVolumeW(findHandle, volBuf, (uint)volBuf.Capacity)) {
                int nextErr = Marshal.GetLastWin32Error();
                if (nextErr == 18) break; // ERROR_NO_MORE_FILES
                if (nextErr == 5) {
                  throw new UnauthorizedAccessException("Access denied continuing mounted volume enumeration: " + new Win32Exception(nextErr).Message);
                }
                throw new IOException("Failed to continue mounted volume enumeration via FindNextVolumeW: " + new Win32Exception(nextErr).Message, new Win32Exception(nextErr));
              }
            }
          } finally {
            FindVolumeClose(findHandle);
          }
        }

        // Fallback probe if referencePath resolved to a volume path whose GUID
        // root could not be queried (e.g. non-local mount) and enumeration found none.
        if (String.IsNullOrEmpty(canonicalFastGuid) && !String.IsNullOrEmpty(fastVolPath) &&
            probeState.DistinctMatchingMountedVolumes == 0) {
          string normFast = NormalizeVolumeRootPath(fastVolPath);
          if (!String.IsNullOrEmpty(normFast) && visitedVolumeRoots.Add(normFast)) {
            TryProbeMountedVolumeForFileId(
              normFast, normFast, expectedFileId, isExtended,
              volSerial64, volumeSerial, extHigh, extLow, indexHigh, indexLow,
              desiredAccess, probeState);
          }
        }

        if (probeState.SawBlockedReparse) {
          status = ByIdOpenStatus.BlockedReparse;
          return false;
        }
        if (probeState.SawUnexpectedTarget) {
          status = ByIdOpenStatus.UnexpectedTarget;
          return false;
        }
        if (probeState.SawAccessDenied) {
          throw new UnauthorizedAccessException("Access denied opening or verifying directory by File-ID " + expectedFileId);
        }
        if (probeState.SawInconclusiveOpen) {
          status = ByIdOpenStatus.VolumeUnavailable;
          return false;
        }
        if (probeState.FoundHandle != null) {
          if (probeState.DistinctMatchingMountedVolumes == 1) {
            pinnedHandle = probeState.FoundHandle;
            probeState.FoundHandle = null;
            status = ByIdOpenStatus.Found;
            return true;
          }
          status = ByIdOpenStatus.VolumeUnavailable;
          return false;
        }
        if ((probeState.SawConfirmedDeleted || probeState.SawGuardedNtfsDeleted) &&
            probeState.DistinctMatchingMountedVolumes == 1) {
          status = ByIdOpenStatus.ConfirmedDeletedOnMatchingVolume;
          return false;
        }
        status = ByIdOpenStatus.VolumeUnavailable;
        return false;
      } finally {
        if (probeState.FoundHandle != null) {
          probeState.FoundHandle.Dispose();
          probeState.FoundHandle = null;
        }
      }
    }

    static SecurityIdentifier TryGetOwnerSidByNtfsFileId(string referencePath, string expectedFileId, out ByIdOpenStatus status) {
      status = ByIdOpenStatus.VolumeUnavailable;
      if (String.IsNullOrEmpty(expectedFileId)) return null;
      SafeFileHandle handle;
      if (!OpenHandleByNtfsFileId(referencePath, expectedFileId, READ_CONTROL | FILE_READ_ATTRIBUTES, out handle, out status)) {
        if (status == ByIdOpenStatus.ConfirmedDeletedOnMatchingVolume) return null;
        if (status == ByIdOpenStatus.BlockedReparse) {
          throw new IOException("Target directory for workspace File-ID " + expectedFileId + " is a reparse point; preserving recovery state");
        }
        if (status == ByIdOpenStatus.UnexpectedTarget) {
          throw new IOException("File-ID lookup returned unexpected or unverified target for workspace File-ID " + expectedFileId + "; preserving recovery state");
        }
        throw new IOException("Volume for workspace File-ID " + expectedFileId + " is currently unavailable; preserving recovery state for remount");
      }
      using (handle) {
        IntPtr ownerPtr, group, dacl, sacl, sd;
        uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
          out ownerPtr, out group, out dacl, out sacl, out sd);
        if (err != 0) {
          if (err == 5)
            throw new UnauthorizedAccessException("Access denied inspecting owner SID by File-ID " + expectedFileId);
          throw new IOException("Failed to inspect owner SID by File-ID " + expectedFileId + ": " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
        }
        try {
          if (ownerPtr == IntPtr.Zero || !IsValidSid(ownerPtr))
            throw new IOException("Target directory opened by File-ID has no valid owner SID: " + expectedFileId);
          return new SecurityIdentifier(ownerPtr);
        } finally {
          if (sd != IntPtr.Zero) LocalFree(sd);
        }
      }
    }

    // Pinned-handle live-label idempotency guard (DSH R16 #6 P1 & Pi R17 #4/#5):
    // BEFORE calling SetSecurityInfo(..., LABEL_SECURITY_INFORMATION, ...), read
    // the directory's CURRENT live Mandatory Integrity Label SDDL from the EXACT
    // SAME pinned handle. ONLY call SetSecurityInfo when the live label is STILL
    // the exact launcher-applied Low Integrity label (OICI/CIOI, NW/0x1, LW/S-1-16-4096,
    // non-inherited) AND originalSddl is NOT already that exact launcher-applied label!
    // Thus original S:(ML;;NW;;;LW) IS restored back to S:(ML;;NW;;;LW), while an
    // already-restored or admin-modified label (High/Medium/non-OICI Low/NR/ID)
    // is NEVER overwritten!
    static void RestoreMandatoryLabelOnHandle(SafeFileHandle handle, string originalSddl) {
      if (IsLauncherAppliedLowIntegrityLabelSddl(originalSddl)) return;
      string liveLabel = ReadMandatoryLabelSddlFromPinnedHandle(handle, "<pinned-handle>");
      if (!IsLauncherAppliedLowIntegrityLabelSddl(liveLabel)) return;
      if (String.IsNullOrEmpty(originalSddl) || originalSddl == "S:") {
        uint err = SetSecurityInfo(handle, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION,
          IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
        if (err != 0) {
          if (err == 5)
            throw new UnauthorizedAccessException("Access denied clearing temporary Low Integrity mandatory label on workspace");
          throw new IOException("Failed to clear temporary Low Integrity mandatory label on workspace: " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
        }
        return;
      }
      IntPtr sd; uint sdSize;
      Check(ConvertStringSecurityDescriptorToSecurityDescriptorW(originalSddl, SDDL_REVISION_1, out sd, out sdSize));
      try {
        bool present, defaulted; IntPtr sacl;
        Check(GetSecurityDescriptorSacl(sd, out present, out sacl, out defaulted));
        uint err = SetSecurityInfo(handle, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION,
          IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, present ? sacl : IntPtr.Zero);
        if (err != 0) {
          if (err == 5)
            throw new UnauthorizedAccessException("Access denied restoring workspace mandatory label");
          throw new IOException("Failed to restore workspace mandatory label: " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
        }
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    static bool RestoreMandatoryLabelByFileId(string referencePath, string originalSddl, string expectedFileId) {
      if (String.IsNullOrEmpty(expectedFileId)) return false;
      SafeFileHandle handle;
      ByIdOpenStatus status;
      if (!OpenHandleByNtfsFileId(referencePath, expectedFileId, READ_CONTROL | WRITE_OWNER | FILE_READ_ATTRIBUTES, out handle, out status)) {
        if (status == ByIdOpenStatus.ConfirmedDeletedOnMatchingVolume) return false;
        if (status == ByIdOpenStatus.BlockedReparse)
          throw new IOException("Target directory for workspace File-ID " + expectedFileId + " is a reparse point; preserving recovery state");
        if (status == ByIdOpenStatus.UnexpectedTarget)
          throw new IOException("File-ID lookup returned unexpected or unverified target for workspace File-ID " + expectedFileId + "; preserving recovery state");
        throw new IOException("NTFS volume for workspace File-ID " + expectedFileId + " is currently unavailable; preserving recovery state for remount");
      }
      using (handle) {
        RestoreMandatoryLabelOnHandle(handle, originalSddl);
        return true;
      }
    }

    static bool RestoreOrphanSharedPathByFileId(string referencePath, SharedPathState combined, List<string> loadedFiles) {
      if (combined == null || !combined.AppliedLowLabel || String.IsNullOrEmpty(combined.FileId)) return false;
      SafeFileHandle handle;
      ByIdOpenStatus status;
      if (!OpenHandleByNtfsFileId(referencePath, combined.FileId, READ_CONTROL | WRITE_OWNER | FILE_READ_ATTRIBUTES, out handle, out status)) {
        if (status == ByIdOpenStatus.ConfirmedDeletedOnMatchingVolume) return false;
        if (status == ByIdOpenStatus.BlockedReparse)
          throw new IOException("Orphan directory for File-ID " + combined.FileId + " is a reparse point; preserving state");
        if (status == ByIdOpenStatus.UnexpectedTarget)
          throw new IOException("File-ID lookup returned unexpected or unverified target for orphan File-ID " + combined.FileId + "; preserving state");
        throw new IOException("NTFS volume for orphan File-ID " + combined.FileId + " is currently unavailable; preserving state for remount");
      }
      using (handle) {
        IntPtr ownerPtr, group, dacl, sacl, sd;
        uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
          out ownerPtr, out group, out dacl, out sacl, out sd);
        if (err != 0) {
          if (err == 5)
            throw new UnauthorizedAccessException("Access denied inspecting owner SID for orphan File-ID restoration: " + combined.FileId);
          throw new IOException("Failed to inspect owner SID for orphan File-ID restoration: " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
        }
        SecurityIdentifier targetOwner;
        try {
          if (ownerPtr == IntPtr.Zero || !IsValidSid(ownerPtr))
            throw new IOException("Orphan directory opened by File-ID has no valid owner SID: " + combined.FileId);
          targetOwner = new SecurityIdentifier(ownerPtr);
        } finally {
          if (sd != IntPtr.Zero) LocalFree(sd);
        }
        for (int i = 0; i < loadedFiles.Count; ++i) {
          VerifyTrustedSharedStateFile(loadedFiles[i], targetOwner, null, handle);
        }
        RestoreMandatoryLabelOnHandle(handle, combined.OriginalLabelSddl);
        return true;
      }
    }

    // Restore the Mandatory Integrity Label onto a single pinned SafeFileHandle
    // opened with READ_CONTROL | WRITE_OWNER | FILE_READ_ATTRIBUTES and
    // FILE_FLAG_OPEN_REPARSE_POINT, verified on THAT EXACT HANDLE to match
    // expectedFileId and guarded by the live-label idempotency check. If oldPath
    // returns ERROR_ACCESS_DENIED (5), 2/3/123, reparse, or File-ID mismatch,
    // fall back directly to RestoreMandatoryLabelByFileId so an unreadable
    // replacement at oldPath NEVER blocks last-holder label restoration!
    static void RestoreMandatoryLabelPinned(string path, string originalSddl, string expectedFileId) {
      if (String.IsNullOrEmpty(expectedFileId)) return;
      if (String.IsNullOrEmpty(path)) {
        RestoreMandatoryLabelByFileId(path, originalSddl, expectedFileId);
        return;
      }
      bool fallbackToById = false;
      using (SafeFileHandle handle = CreateFileW(
        path,
        READ_CONTROL | WRITE_OWNER | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero)) {
        if (handle.IsInvalid) {
          int openErr = Marshal.GetLastWin32Error();
          if (IsDefinitiveMissingPathError(openErr) || openErr == 5) {
            fallbackToById = true;
          } else {
            throw new IOException("Failed to open pinned handle to restore mandatory label on " + path + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
          }
        } else {
          ByHandleFileInformation info;
          if (!GetFileInformationByHandle(handle, out info)) {
            int infoErr = Marshal.GetLastWin32Error();
            if (IsDefinitiveMissingPathError(infoErr) || infoErr == 5) {
              fallbackToById = true;
            } else {
              throw new IOException("Failed to inspect pinned handle File-ID before restoring mandatory label on " + path + ": " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
            }
          } else if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
                     !HandleMatchesExpectedFileIdentity(handle, info, expectedFileId)) {
            fallbackToById = true;
          } else {
            RestoreMandatoryLabelOnHandle(handle, originalSddl);
            return;
          }
        }
      }
      if (fallbackToById) {
        RestoreMandatoryLabelByFileId(path, originalSddl, expectedFileId);
      }
    }

    static void RestoreMandatoryLabel(string path, string originalSddl) {
      if (String.IsNullOrEmpty(path)) return;
      using (SafeFileHandle handle = CreateFileW(
        path,
        READ_CONTROL | WRITE_OWNER | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero)) {
        if (handle.IsInvalid) {
          int openErr = Marshal.GetLastWin32Error();
          if (IsDefinitiveMissingPathError(openErr)) return;
          if (openErr == 5)
            throw new UnauthorizedAccessException("Access denied opening pinned handle to restore mandatory label on " + path);
          throw new IOException("Failed to open pinned handle to restore mandatory label on " + path + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
        }
        ByHandleFileInformation info;
        if (!GetFileInformationByHandle(handle, out info)) {
          int infoErr = Marshal.GetLastWin32Error();
          throw new IOException("Failed to inspect attributes before restoring mandatory label on " + path + ": " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
        }
        if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
          throw new IOException("Reparse point in sandbox grant");
        RestoreMandatoryLabelOnHandle(handle, originalSddl);
      }
    }

    static string NormalizedExactPath(string path) {
      string full = Path.GetFullPath(path);
      string root = Path.GetPathRoot(full);
      if (!String.IsNullOrEmpty(root) && full.Length > root.Length) {
        full = full.TrimEnd('\\', '/');
      }
      return full;
    }

    static string CanonicalTargetPath(string path) {
      return NormalizedExactPath(path).ToUpperInvariant();
    }

    static bool IsDefinitiveMissingPathError(int win32Error) {
      return win32Error == 2 ||   // ERROR_FILE_NOT_FOUND
             win32Error == 3 ||   // ERROR_PATH_NOT_FOUND
             win32Error == 123;   // ERROR_INVALID_NAME
    }

    static bool IsUnsupportedFileIdError(int win32Error) {
      return win32Error == 1 ||   // ERROR_INVALID_FUNCTION
             win32Error == 50 ||  // ERROR_NOT_SUPPORTED
             win32Error == 87;    // ERROR_INVALID_PARAMETER
    }

    // Derive immutable File Identity preferring 128-bit FILE_ID_INFO
    // (GetFileInformationByHandleEx(FileIdInfo = 18)) across NTFS and ReFS.
    // On ReFS, 128-bit IDs are strictly REQUIRED (never falling back to 64-bit
    // BY_HANDLE_FILE_INFORMATION). On confirmed NTFS, 64-bit fallback is used
    // only if FileIdInfo is unsupported. Returns null ONLY for definitive absence
    // (2/3/123) or filesystems without File-ID support; ALWAYS throws
    // UnauthorizedAccessException (5) or IOException on transient errors.
    static string TryGetNtfsFileId(string path) {
      if (String.IsNullOrEmpty(path)) return null;
      using (SafeFileHandle handle = CreateFileW(
        path,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero)) {
        if (handle.IsInvalid) {
          int openErr = Marshal.GetLastWin32Error();
          if (IsDefinitiveMissingPathError(openErr)) return null;
          if (openErr == 5)
            throw new UnauthorizedAccessException("Access denied querying NTFS File-ID on " + path);
          throw new IOException("Transient error querying NTFS File-ID on " + path + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
        }
        ByHandleFileInformation info;
        if (!GetFileInformationByHandle(handle, out info)) {
          int infoErr = Marshal.GetLastWin32Error();
          if (IsDefinitiveMissingPathError(infoErr) || IsUnsupportedFileIdError(infoErr)) return null;
          if (infoErr == 5)
            throw new UnauthorizedAccessException("Access denied reading NTFS File-ID on " + path);
          throw new IOException("Transient error reading NTFS File-ID on " + path + ": " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
        }
        if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
          throw new IOException("Reparse point in sandbox target: " + path);
        return TryGetFileIdentityFromHandle(handle, info, path);
      }
    }

    // Read-only legacy 64-bit FID: query accepted STRICTLY on confirmed "NTFS"
    // volumes (returns null on ReFS and non-NTFS volumes; propagates 5 / transient I/O).
    static string TryGetLegacyNtfsFileId(string path) {
      if (String.IsNullOrEmpty(path)) return null;
      using (SafeFileHandle handle = CreateFileW(
        path,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero)) {
        if (handle.IsInvalid) {
          int openErr = Marshal.GetLastWin32Error();
          if (IsDefinitiveMissingPathError(openErr)) return null;
          if (openErr == 5)
            throw new UnauthorizedAccessException("Access denied querying legacy NTFS File-ID on " + path);
          throw new IOException("Transient error querying legacy NTFS File-ID on " + path + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
        }
        ByHandleFileInformation info;
        if (!GetFileInformationByHandle(handle, out info)) {
          int infoErr = Marshal.GetLastWin32Error();
          if (IsDefinitiveMissingPathError(infoErr) || IsUnsupportedFileIdError(infoErr)) return null;
          if (infoErr == 5)
            throw new UnauthorizedAccessException("Access denied reading legacy NTFS File-ID on " + path);
          throw new IOException("Transient error reading legacy NTFS File-ID on " + path + ": " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
        }
        if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
          throw new IOException("Reparse point in sandbox target: " + path);
        if (!IsNtfsFileSystem(GetHandleFileSystemNameStrict(handle, path))) return null;
        return FormatNtfsFileIdentity(info);
      }
    }

    static string TryGetExtendedFileIdFromHandle(SafeFileHandle handle) {
      if (handle == null || handle.IsInvalid) return null;
      FILE_ID_INFO idInfo;
      if (!GetFileInformationByHandleEx(handle, FileIdInfoClass, out idInfo, (uint)Marshal.SizeOf(typeof(FILE_ID_INFO)))) {
        return null;
      }
      return FormatExtendedFileIdentity(idInfo);
    }

    static string TryGetLegacyNtfsFileIdFromHandle(SafeFileHandle handle, ByHandleFileInformation info, string contextPath = null) {
      if (handle == null || handle.IsInvalid) return null;
      if (!IsNtfsFileSystem(GetHandleFileSystemNameStrict(handle, contextPath))) return null;
      return FormatNtfsFileIdentity(info);
    }

    static bool IsNtfsCanonical64FileId(string fileId) {
      return !String.IsNullOrEmpty(fileId) && fileId.StartsWith("FID:", StringComparison.Ordinal);
    }

    // Atomically capture the SINGLE canonical per-filesystem primaryFileId AND
    // (strictly on confirmed "NTFS") any optional stray intermediate 128-bit
    // companionFileId from ONE single pinned handle (DSH R16 #12 & #14):
    // - Confirmed "NTFS": primaryFileId = 64-bit FID:<vol32>:<hi>:<lo> (so old
    //   and new binaries share ONE state-<fid64>.json file in BOTH old->new and
    //   new->old acquisition orders with ZERO dual-file mirror-write!), while
    //   companionFileId holds FID128: strictly to read/merge/retire any stray
    //   intermediate state-<fid128>.json file on NTFS.
    // - Confirmed "ReFS": primaryFileId = 128-bit FID128:<vol64>:<hi>:<lo>,
    //   companionFileId = null (NEVER 64-bit on ReFS!).
    // - Indeterminate filesystem (GetVolumeInformationByHandleW failure): throws
    //   fail-closed!
    // - When expectedFileId is provided (DSH R16 #13): verifies
    //   HandleMatchesExpectedFileIdentity(handle, info, expectedFileId) on THAT
    //   EXACT pinned handle and throws IOException fail-closed on mismatch/absence!
    static void TryGetNtfsFileIdentities(string path, out string primaryFileId, out string companionFileId) {
      TryGetNtfsFileIdentities(path, out primaryFileId, out companionFileId, null);
    }

    static void TryGetNtfsFileIdentities(string path, out string primaryFileId, out string companionFileId, string expectedFileId) {
      primaryFileId = null;
      companionFileId = null;
      if (String.IsNullOrEmpty(path)) {
        if (!String.IsNullOrEmpty(expectedFileId)) {
          throw new IOException("Target path missing while verifying expected File-ID " + expectedFileId);
        }
        return;
      }
      using (SafeFileHandle handle = CreateFileW(
        path,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero)) {
        if (handle.IsInvalid) {
          int openErr = Marshal.GetLastWin32Error();
          if (IsDefinitiveMissingPathError(openErr)) {
            if (!String.IsNullOrEmpty(expectedFileId)) {
              throw new IOException("Target directory disappeared before shared state acquisition (expected File-ID " + expectedFileId + "): " + path);
            }
            return;
          }
          if (openErr == 5)
            throw new UnauthorizedAccessException("Access denied querying NTFS File-ID on " + path);
          throw new IOException("Transient error querying NTFS File-ID on " + path + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
        }
        ByHandleFileInformation info;
        if (!GetFileInformationByHandle(handle, out info)) {
          int infoErr = Marshal.GetLastWin32Error();
          if (IsDefinitiveMissingPathError(infoErr) || IsUnsupportedFileIdError(infoErr)) {
            if (!String.IsNullOrEmpty(expectedFileId)) {
              throw new IOException("Target directory attributes unavailable while verifying expected File-ID " + expectedFileId + " on " + path);
            }
            return;
          }
          if (infoErr == 5)
            throw new UnauthorizedAccessException("Access denied reading NTFS File-ID on " + path);
          throw new IOException("Transient error reading NTFS File-ID on " + path + ": " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
        }
        if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
          throw new IOException("Reparse point in sandbox target: " + path);
        if (!String.IsNullOrEmpty(expectedFileId) && !HandleMatchesExpectedFileIdentity(handle, info, expectedFileId)) {
          throw new IOException("Target directory File-ID changed (expected " + expectedFileId + ") before shared state acquisition on " + path);
        }
        string fsName = GetHandleFileSystemNameStrict(handle, path);
        primaryFileId = TryGetFileIdentityFromHandle(handle, info, path);
        if (IsNtfsFileSystem(fsName)) {
          string stray128 = TryGetExtendedFileIdFromHandle(handle);
          if (!String.IsNullOrEmpty(stray128) &&
              !String.Equals(stray128, primaryFileId, StringComparison.Ordinal)) {
            companionFileId = stray128;
          }
        }
        if (!String.IsNullOrEmpty(expectedFileId) &&
            (String.IsNullOrEmpty(primaryFileId) || !String.Equals(primaryFileId, expectedFileId, StringComparison.Ordinal))) {
          throw new IOException("Target directory File-ID mismatch (expected " + expectedFileId + ", got " + (primaryFileId != null ? primaryFileId : "<null>") + ") on " + path);
        }
      }
    }

    static void TryResolveCompanionNtfsFileIdsFromHandle(SafeFileHandle handle, out string extended128FileId, out string legacyNtfs64FileId, string contextPath = null) {
      extended128FileId = null;
      legacyNtfs64FileId = null;
      if (handle == null || handle.IsInvalid) return;
      string fsName = GetHandleFileSystemNameStrict(handle, contextPath);
      if (!IsNtfsFileSystem(fsName)) return;
      ByHandleFileInformation info;
      if (!GetFileInformationByHandle(handle, out info)) {
        int infoErr = Marshal.GetLastWin32Error();
        if (infoErr == 5)
          throw new UnauthorizedAccessException("Access denied reading companion NTFS File-ID on " + (!String.IsNullOrEmpty(contextPath) ? contextPath : "<handle>"));
        throw new IOException("Failed to read companion NTFS File-ID on " + (!String.IsNullOrEmpty(contextPath) ? contextPath : "<handle>") + ": " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
      }
      if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return;
      extended128FileId = TryGetExtendedFileIdFromHandle(handle);
      legacyNtfs64FileId = FormatNtfsFileIdentity(info);
    }

    static void TryDiscoverCompanionNtfsFileIdsById(string referencePath, string expectedFileId, out string extended128FileId, out string legacyNtfs64FileId) {
      extended128FileId = null;
      legacyNtfs64FileId = null;
      if (String.IsNullOrEmpty(expectedFileId)) return;
      SafeFileHandle probeHandle;
      ByIdOpenStatus probeStatus;
      if (OpenHandleByNtfsFileId(referencePath, expectedFileId, FILE_READ_ATTRIBUTES, out probeHandle, out probeStatus)) {
        using (probeHandle) {
          TryResolveCompanionNtfsFileIdsFromHandle(probeHandle, out extended128FileId, out legacyNtfs64FileId, expectedFileId);
        }
      }
    }

    // Capture a secondary target's verified File-ID AND NULL-DACL status
    // atomically from ONE single pinned handle:
    // - Returns "" ONLY when the path is definitively absent (2/3/123).
    // - If the target EXISTS (handle opened) but fails verified File-ID capture
    //   (e.g., returns null on ReFS), THROW IOException fail-closed instead of
    //   serializing "" and continuing without a verified File-ID!
    static string CaptureSecondaryTargetFileId(string path, out bool isNullDacl) {
      isNullDacl = false;
      if (String.IsNullOrEmpty(path)) return "";
      using (SafeFileHandle handle = CreateFileW(
        path,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero)) {
        if (handle.IsInvalid) {
          int openErr = Marshal.GetLastWin32Error();
          if (IsDefinitiveMissingPathError(openErr)) return "";
          if (openErr == 5)
            throw new UnauthorizedAccessException("Access denied capturing File-ID on secondary sandbox target " + path);
          throw new IOException("Transient error capturing File-ID on secondary sandbox target " + path + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
        }
        ByHandleFileInformation info;
        if (!GetFileInformationByHandle(handle, out info)) {
          int infoErr = Marshal.GetLastWin32Error();
          if (infoErr == 5)
            throw new UnauthorizedAccessException("Access denied reading attributes on secondary sandbox target " + path);
          throw new IOException("Failed to inspect attributes on existing secondary sandbox target " + path + ": " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
        }
        if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
          throw new IOException("Reparse point in sandbox target: " + path);
        string fid = TryGetFileIdentityFromHandle(handle, info, path);
        if (String.IsNullOrEmpty(fid)) {
          throw new IOException("Refusing to provision sandbox ACL without a verified File-ID on existing target: " + path);
        }
        IntPtr owner, group, dacl, sacl, sd;
        uint daclErr = GetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
          out owner, out group, out dacl, out sacl, out sd);
        if (daclErr != 0) {
          if (daclErr == 5)
            throw new UnauthorizedAccessException("Access denied inspecting DACL on secondary sandbox target " + path);
          throw new IOException("Failed to inspect DACL on secondary sandbox target " + path + ": " + new Win32Exception((int)daclErr).Message, new Win32Exception((int)daclErr));
        }
        try {
          isNullDacl = (dacl == IntPtr.Zero);
        } finally {
          if (sd != IntPtr.Zero) LocalFree(sd);
        }
        return fid;
      }
    }

    static bool FileIdMatchesAuthoritative(string candidateFileId, string primaryFileId, string equivalentCompanionNtfsFileId) {
      if (String.IsNullOrEmpty(candidateFileId)) return false;
      if (!String.IsNullOrEmpty(primaryFileId) &&
          String.Equals(candidateFileId, primaryFileId, StringComparison.Ordinal)) {
        return true;
      }
      if (!String.IsNullOrEmpty(equivalentCompanionNtfsFileId) &&
          (equivalentCompanionNtfsFileId.StartsWith("FID:", StringComparison.Ordinal) ||
           equivalentCompanionNtfsFileId.StartsWith("FID128:", StringComparison.Ordinal)) &&
          String.Equals(candidateFileId, equivalentCompanionNtfsFileId, StringComparison.Ordinal)) {
        return true;
      }
      return false;
    }

    static string LegacyPathStateHash(string path) {
      return Sha256Hex(CanonicalTargetPath(path));
    }

    static string PathStateHashFromFileId(string verifiedFileId) {
      if (String.IsNullOrEmpty(verifiedFileId)) return null;
      string normalized = (verifiedFileId.StartsWith("FID:", StringComparison.Ordinal) ||
                           verifiedFileId.StartsWith("FID128:", StringComparison.Ordinal))
        ? verifiedFileId
        : "FID:" + verifiedFileId;
      return Sha256Hex(normalized);
    }

    static string PathStateHash(string path) {
      string fid = TryGetNtfsFileId(path);
      if (!String.IsNullOrEmpty(fid)) {
        return Sha256Hex(fid);
      }
      return LegacyPathStateHash(path);
    }

    // Compute the exact state hash directly from an already-verified NTFS File-ID
    // WITHOUT re-querying the filesystem (never discarding verified File-ID F to
    // fall back to pathname hash on a transient error or concurrent swap).
    static string PathStateHash(string path, string verifiedFileId) {
      if (!String.IsNullOrEmpty(verifiedFileId)) {
        return PathStateHashFromFileId(verifiedFileId);
      }
      return LegacyPathStateHash(path);
    }

    static bool MatchesPathIdentity(SharedPathState state, string workspacePath, string expectedFileId, string equivalentCompanionNtfsFileId = null) {
      if (state == null) return false;
      if (!String.IsNullOrEmpty(expectedFileId) || !String.IsNullOrEmpty(equivalentCompanionNtfsFileId)) {
        if (!String.IsNullOrEmpty(state.FileId)) {
          // Accept renamed workspace whenever the recorded File-ID matches
          // expectedFileId (or confirmed-NTFS companionFileId), even if
          // state.CanonicalPath holds the pre-rename path.
          return FileIdMatchesAuthoritative(state.FileId, expectedFileId, equivalentCompanionNtfsFileId);
        }
        if (!String.IsNullOrEmpty(state.CanonicalPath)) {
          string stateFid = TryGetNtfsFileId(state.CanonicalPath);
          if (!String.IsNullOrEmpty(stateFid)) {
            return FileIdMatchesAuthoritative(stateFid, expectedFileId, equivalentCompanionNtfsFileId);
          }
        }
      }
      return !String.IsNullOrEmpty(state.CanonicalPath) &&
        String.Equals(CanonicalTargetPath(state.CanonicalPath), CanonicalTargetPath(workspacePath), StringComparison.Ordinal);
    }

    // Validate a pre-File-ID legacy path-hash state file during rolling upgrade
    // so live holders can be adopted into the File-ID state file without ever
    // adopting a mismatched File-ID or case-sensitive NTFS sibling.
    static bool MatchesLegacyPathState(SharedPathState state, string workspacePath, string expectedFileId, string equivalentCompanionNtfsFileId = null) {
      if (state == null || String.IsNullOrEmpty(state.CanonicalPath)) return false;
      if (!String.Equals(CanonicalTargetPath(state.CanonicalPath), CanonicalTargetPath(workspacePath), StringComparison.Ordinal)) {
        return false;
      }
      if (!String.IsNullOrEmpty(expectedFileId) || !String.IsNullOrEmpty(equivalentCompanionNtfsFileId)) {
        if (!String.IsNullOrEmpty(state.FileId)) {
          return FileIdMatchesAuthoritative(state.FileId, expectedFileId, equivalentCompanionNtfsFileId);
        }
        string stateFid = TryGetNtfsFileId(state.CanonicalPath);
        if (!String.IsNullOrEmpty(stateFid) &&
            !FileIdMatchesAuthoritative(stateFid, expectedFileId, equivalentCompanionNtfsFileId)) {
          return false;
        }
      }
      return true;
    }

    // Strictly verify that the live object currently at targetPath still has
    // the exact recorded File-ID before restoring any Mandatory Integrity Label.
    // Supports canonical 64-bit FID: on confirmed NTFS, 128-bit FID128: on ReFS,
    // and stray intermediate FID128: on confirmed NTFS (strictly rejecting FID: on ReFS).
    // Fail closed whenever stateFileId is missing/empty; propagate transient I/O
    // or access errors instead of mistaking them for a deleted target.
    static bool MatchesLiveFileIdentity(string targetPath, string stateFileId) {
      if (String.IsNullOrEmpty(targetPath)) return false;
      if (String.IsNullOrEmpty(stateFileId)) return false;
      string liveFid = TryGetNtfsFileId(targetPath);
      if (!String.IsNullOrEmpty(liveFid) &&
          liveFid.StartsWith("FID:", StringComparison.Ordinal) &&
          stateFileId.StartsWith("FID128:", StringComparison.Ordinal)) {
        string livePrimaryFid, liveCompanionFid;
        TryGetNtfsFileIdentities(targetPath, out livePrimaryFid, out liveCompanionFid);
        return !String.IsNullOrEmpty(liveCompanionFid) &&
          String.Equals(liveCompanionFid, stateFileId, StringComparison.Ordinal);
      }
      return !String.IsNullOrEmpty(liveFid) &&
        String.Equals(liveFid, stateFileId, StringComparison.Ordinal);
    }

    static bool MatchesPathHash(string targetPath, string stateFileId, string expectedHash) {
      if (String.IsNullOrEmpty(expectedHash)) return false;
      if (!String.IsNullOrEmpty(stateFileId) &&
          String.Equals(Sha256Hex(stateFileId), expectedHash, StringComparison.OrdinalIgnoreCase)) {
        return true;
      }
      if (!String.IsNullOrEmpty(targetPath)) {
        string liveFid = TryGetNtfsFileId(targetPath);
        if (!String.IsNullOrEmpty(liveFid) &&
            String.Equals(Sha256Hex(liveFid), expectedHash, StringComparison.OrdinalIgnoreCase)) {
          return true;
        }
        if (!String.IsNullOrEmpty(liveFid) && liveFid.StartsWith("FID:", StringComparison.Ordinal)) {
          string livePrimaryFid, liveCompanionFid;
          TryGetNtfsFileIdentities(targetPath, out livePrimaryFid, out liveCompanionFid);
          if (!String.IsNullOrEmpty(liveCompanionFid) &&
              String.Equals(Sha256Hex(liveCompanionFid), expectedHash, StringComparison.OrdinalIgnoreCase)) {
            return true;
          }
        }
      }
      if (!String.IsNullOrEmpty(targetPath) &&
          String.Equals(Sha256Hex(CanonicalTargetPath(targetPath)), expectedHash, StringComparison.OrdinalIgnoreCase)) {
        return true;
      }
      return false;
    }

    static bool IsSameOrDescendant(string parent, string child) {
      string p = CanonicalTargetPath(parent);
      string c = CanonicalTargetPath(child);
      if (c == p) return true;
      string prefix = p.EndsWith("\\", StringComparison.Ordinal) ? p : p + "\\";
      return c.StartsWith(prefix, StringComparison.Ordinal);
    }

    static void EnsureDirNotReparse(string path) {
      if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
        throw new IOException("Reparse point in shared sandbox state directory: " + path);
    }

    static SecurityIdentifier TryGetPathOwnerSid(string path) {
      if (String.IsNullOrEmpty(path)) return null;
      using (SafeFileHandle handle = CreateFileW(
        path,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero)) {
        if (handle.IsInvalid) {
          int openErr = Marshal.GetLastWin32Error();
          if (IsDefinitiveMissingPathError(openErr)) return null;
          if (openErr == 5)
            throw new UnauthorizedAccessException("Access denied inspecting owner SID on " + path);
          throw new IOException("Failed to inspect owner SID on " + path + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
        }
        ByHandleFileInformation info;
        if (!GetFileInformationByHandle(handle, out info)) {
          int infoErr = Marshal.GetLastWin32Error();
          if (IsDefinitiveMissingPathError(infoErr)) return null;
          if (infoErr == 5)
            throw new UnauthorizedAccessException("Access denied inspecting attributes on " + path);
          throw new IOException("Failed to inspect attributes on " + path + ": " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
        }
        if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
          throw new IOException("Reparse point in sandbox target: " + path);
        IntPtr ownerPtr, group, dacl, sacl, sd;
        uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
          out ownerPtr, out group, out dacl, out sacl, out sd);
        if (err != 0) {
          if (err == 5)
            throw new UnauthorizedAccessException("Access denied inspecting owner SID on " + path);
          throw new IOException("Failed to inspect owner SID on " + path + ": " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
        }
        try {
          if (ownerPtr == IntPtr.Zero || !IsValidSid(ownerPtr))
            throw new IOException("Target path has no valid owner SID: " + path);
          return new SecurityIdentifier(ownerPtr);
        } finally {
          if (sd != IntPtr.Zero) LocalFree(sd);
        }
      }
    }

    static SecurityIdentifier GetPathOwnerSid(string path) {
      SecurityIdentifier owner = TryGetPathOwnerSid(path);
      if (owner == null)
        throw new IOException("Target path missing for owner inspection: " + path);
      return owner;
    }

    static SecurityIdentifier GetOwnerSid(string path) {
      if (String.IsNullOrEmpty(path)) return null;
      if (!Directory.Exists(path) && !File.Exists(path)) return null;
      if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
        throw new IOException("Reparse point in sandbox target: " + path);
      IntPtr ownerPtr, group, dacl, sacl, sd;
      uint err = GetNamedSecurityInfoW(path, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
        out ownerPtr, out group, out dacl, out sacl, out sd);
      if (err != 0) return null;
      try {
        if (ownerPtr == IntPtr.Zero || !IsValidSid(ownerPtr)) return null;
        return new SecurityIdentifier(ownerPtr);
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    static bool IsCurrentProcessAdminOrSystem() {
      using (var identity = WindowsIdentity.GetCurrent()) {
        if (identity == null || identity.User == null) return false;
        if (identity.User.IsWellKnown(WellKnownSidType.LocalSystemSid)) return true;
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
      }
    }

    static SecurityIdentifier GetCurrentProcessAdminOrSystemOwnerSid() {
      using (var identity = WindowsIdentity.GetCurrent()) {
        if (identity == null || identity.User == null) return null;
        if (identity.User.IsWellKnown(WellKnownSidType.LocalSystemSid)) {
          return new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        }
        var principal = new WindowsPrincipal(identity);
        if (principal.IsInRole(WindowsBuiltInRole.Administrator)) {
          return new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        }
        return null;
      }
    }

    static bool IsBroadUntrustedPrincipal(SecurityIdentifier sid) {
      if (sid == null) return true;
      return sid.IsWellKnown(WellKnownSidType.AuthenticatedUserSid) ||
             sid.IsWellKnown(WellKnownSidType.WorldSid) ||
             sid.IsWellKnown(WellKnownSidType.AnonymousSid) ||
             sid.IsWellKnown(WellKnownSidType.BuiltinUsersSid);
    }

    static bool IsTrustedOwnerOrWriterSid(SecurityIdentifier candidate, SecurityIdentifier currentUserSid, SecurityIdentifier workspaceOwnerSid) {
      if (candidate == null) return false;
      if (candidate.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
          candidate.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)) return true;
      if (currentUserSid != null && candidate.Equals(currentUserSid)) return true;
      if (workspaceOwnerSid != null && candidate.Equals(workspaceOwnerSid) &&
          IsTrustedWorkspaceOwnerSid(workspaceOwnerSid)) return true;
      return false;
    }

    // Standard Windows sticky-directory ACL for %ProgramData%\UnitFlow\grants:
    // SYSTEM & Administrators: FullControl; CREATOR OWNER: FullControl on
    // created subfolders/files only (InheritOnly); Authenticated Users:
    // ListDirectory | CreateFiles | AppendData | Traverse | ReadPermissions |
    // ReadAttributes | Synchronize ONLY on the directory itself
    // (InheritanceFlags.None — NEVER Write/Delete/Modify/ChangePermissions/
    // TakeOwnership on the directory or other users' files!). ListDirectory
    // exposes only opaque SHA-256 state filenames so standard workspace owners
    // can enumerate and sweep orphan records while per-file DACLs protect file
    // contents; ReadPermissions (READ_CONTROL) and ReadAttributes allow a
    // second non-owner standard account to inspect owner + DACL and verify trust.
    static DirectorySecurity BuildStickySharedGrantsDirSecurity() {
      var ds = new DirectorySecurity();
      ds.SetAccessRuleProtection(true, false);
      ds.AddAccessRule(new FileSystemAccessRule(
        new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
        FileSystemRights.FullControl,
        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
        PropagationFlags.None,
        AccessControlType.Allow));
      ds.AddAccessRule(new FileSystemAccessRule(
        new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
        FileSystemRights.FullControl,
        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
        PropagationFlags.None,
        AccessControlType.Allow));
      ds.AddAccessRule(new FileSystemAccessRule(
        new SecurityIdentifier(WellKnownSidType.CreatorOwnerSid, null),
        FileSystemRights.FullControl,
        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
        PropagationFlags.InheritOnly,
        AccessControlType.Allow));
      ds.AddAccessRule(new FileSystemAccessRule(
        new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
        FileSystemRights.ListDirectory | FileSystemRights.CreateFiles | FileSystemRights.AppendData |
        FileSystemRights.Traverse | FileSystemRights.ReadPermissions | FileSystemRights.ReadAttributes |
        FileSystemRights.Synchronize,
        InheritanceFlags.None,
        PropagationFlags.None,
        AccessControlType.Allow));
      return ds;
    }

    static DirectorySecurity BuildUserGrantsDirSecurity() {
      var ds = new DirectorySecurity();
      ds.SetAccessRuleProtection(true, false);
      var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
      var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
      SecurityIdentifier currentUserSid = WindowsIdentity.GetCurrent().User;
      ds.AddAccessRule(new FileSystemAccessRule(
        systemSid,
        FileSystemRights.FullControl,
        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
        PropagationFlags.None,
        AccessControlType.Allow));
      ds.AddAccessRule(new FileSystemAccessRule(
        adminsSid,
        FileSystemRights.FullControl,
        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
        PropagationFlags.None,
        AccessControlType.Allow));
      if (currentUserSid != null && !currentUserSid.Equals(systemSid) && !currentUserSid.Equals(adminsSid)) {
        ds.AddAccessRule(new FileSystemAccessRule(
          currentUserSid,
          FileSystemRights.FullControl,
          InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
          PropagationFlags.None,
          AccessControlType.Allow));
      }
      return ds;
    }

    static SecurityIdentifier CurrentUserSid() {
      using (var identity = WindowsIdentity.GetCurrent()) {
        return identity != null ? identity.User : null;
      }
    }

    static List<SecurityIdentifier> TrustedStateSids(SecurityIdentifier workspaceOwnerSid) {
      var sids = new List<SecurityIdentifier>();
      var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
      var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
      sids.Add(systemSid);
      sids.Add(adminsSid);
      SecurityIdentifier currentUserSid = CurrentUserSid();
      if (currentUserSid != null && !currentUserSid.Equals(systemSid) && !currentUserSid.Equals(adminsSid)) {
        sids.Add(currentUserSid);
      }
      if (workspaceOwnerSid != null &&
          !workspaceOwnerSid.Equals(systemSid) && !workspaceOwnerSid.Equals(adminsSid) &&
          (currentUserSid == null || !workspaceOwnerSid.Equals(currentUserSid)) &&
          IsTrustedWorkspaceOwnerSid(workspaceOwnerSid)) {
        sids.Add(workspaceOwnerSid);
      }
      return sids;
    }

    static List<SecurityIdentifier> TrustedStateSids(string workspacePath) {
      SecurityIdentifier workspaceOwner = !String.IsNullOrEmpty(workspacePath) &&
        (Directory.Exists(workspacePath) || File.Exists(workspacePath))
        ? GetOwnerSid(workspacePath) : null;
      return TrustedStateSids(workspaceOwner);
    }

    static FileSecurity BuildWorkspaceBoundStateFileSecurity(SecurityIdentifier workspaceOwnerSid, bool userDirectoryOnly = false) {
      var fs = new FileSecurity();
      fs.SetAccessRuleProtection(true, false);
      var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
      var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
      SecurityIdentifier currentUserSid = CurrentUserSid();
      bool trustedWorkspaceOwner = IsTrustedWorkspaceOwnerSid(workspaceOwnerSid, !userDirectoryOnly);
      bool currentIsWorkspaceOwner = trustedWorkspaceOwner && workspaceOwnerSid != null &&
        currentUserSid != null && currentUserSid.Equals(workspaceOwnerSid);
      fs.AddAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, AccessControlType.Allow));
      fs.AddAccessRule(new FileSystemAccessRule(adminsSid, FileSystemRights.FullControl, AccessControlType.Allow));
      if (currentUserSid != null && !currentUserSid.Equals(systemSid) && !currentUserSid.Equals(adminsSid)) {
        if (userDirectoryOnly || currentIsWorkspaceOwner) {
          fs.AddAccessRule(new FileSystemAccessRule(currentUserSid, FileSystemRights.FullControl, AccessControlType.Allow));
        } else {
          fs.AddAccessRule(new FileSystemAccessRule(currentUserSid, AUTHORIZED_USER_STATE_FILE_RIGHTS, AccessControlType.Allow));
        }
      }
      if (!userDirectoryOnly && workspaceOwnerSid != null && trustedWorkspaceOwner &&
          !workspaceOwnerSid.Equals(systemSid) && !workspaceOwnerSid.Equals(adminsSid) &&
          (currentUserSid == null || !workspaceOwnerSid.Equals(currentUserSid))) {
        fs.AddAccessRule(new FileSystemAccessRule(workspaceOwnerSid, FileSystemRights.FullControl, AccessControlType.Allow));
      }
      if (!userDirectoryOnly) {
        // Strip implicit object-owner READ_CONTROL|WRITE_DAC on machine-wide
        // state files via Windows Vista+ OWNER RIGHTS (S-1-3-4) so a non-owner
        // standard user creating/replacing the file never gains implicit
        // WRITE_DAC, while SYSTEM, Administrators, and workspaceOwnerSid retain
        // FullControl via their explicit ACEs.
        fs.AddAccessRule(new FileSystemAccessRule(OwnerRightsSid, AUTHORIZED_USER_STATE_FILE_RIGHTS, AccessControlType.Allow));
      }
      return fs;
    }

    // Machine-wide %ProgramData%\UnitFlow\grants MUST be owned strictly by
    // SYSTEM or Administrators (never a standard user account!) and have a
    // non-NULL sticky DACL whose every Allow ACE trustee is verified, AND MUST
    // grant Authenticated Users a non-inherited Allow ACE with ListDirectory |
    // CreateFiles | Traverse (zero forbidden bits) so standard owners can sweep.
    static void VerifySharedGrantsDirectorySecurity(string grantsDir) {
      using (SafeFileHandle handle = CreateFileW(
        grantsDir,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero)) {
        if (handle.IsInvalid) {
          int openErr = Marshal.GetLastWin32Error();
          throw new IOException("Failed to open shared sandbox grants directory for security verification: " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
        }
        ByHandleFileInformation fileInfo;
        if (!GetFileInformationByHandle(handle, out fileInfo)) {
          int infoErr = Marshal.GetLastWin32Error();
          throw new IOException("Failed to inspect shared sandbox grants directory attributes: " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
        }
        if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
          throw new IOException("Reparse point in shared sandbox state directory: " + grantsDir);
        if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
          throw new IOException("Shared sandbox grants path is not a directory: " + grantsDir);
        IntPtr ownerPtr, group, daclPtr, sacl, sd;
        uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
          out ownerPtr, out group, out daclPtr, out sacl, out sd);
        if (err != 0)
          throw new IOException("Failed to inspect shared sandbox grants directory ACL: " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
        try {
          if (ownerPtr == IntPtr.Zero || !IsValidSid(ownerPtr))
            throw new IOException("Shared sandbox grants directory has invalid owner SID");
          var dirOwner = new SecurityIdentifier(ownerPtr);
          bool trustedDirOwner =
            dirOwner.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
            dirOwner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid);
          if (!trustedDirOwner) {
            throw new IOException("Shared sandbox grants directory has untrusted non-admin owner: " + dirOwner.Value);
          }
          if (daclPtr == IntPtr.Zero)
            throw new IOException("Shared sandbox grants directory has untrusted NULL DACL; refusing to trust shared holder state");
          uint aceCount = GetAclAceCount(daclPtr);
          uint authUsersNonInheritedMask = 0;
          bool authUsersDeniedRequired = false;
          for (uint i = 0; i < aceCount; ++i) {
            IntPtr acePtr;
            if (!GetAce(daclPtr, i, out acePtr)) {
              int aceErr = Marshal.GetLastWin32Error();
              throw new IOException("Failed to inspect ACE in shared sandbox grants directory DACL: " + new Win32Exception(aceErr).Message, new Win32Exception(aceErr));
            }
            AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
            if (header.AceType == ACCESS_DENIED_ACE_TYPE) {
              if (header.AceSize >= 16 && (header.AceFlags & INHERIT_ONLY_ACE) == 0) {
                IntPtr denySid = new IntPtr(acePtr.ToInt64() + 8);
                if (IsValidSid(denySid)) {
                  var denyPrincipal = new SecurityIdentifier(denySid);
                  if (denyPrincipal.IsWellKnown(WellKnownSidType.AuthenticatedUserSid) ||
                      denyPrincipal.IsWellKnown(WellKnownSidType.WorldSid)) {
                    uint denyMask = ExpandGenericFileRights(unchecked((uint)Marshal.ReadInt32(acePtr, 4)));
                    if ((denyMask & AUTH_USERS_STICKY_REQUIRED_MASK) != 0) {
                      authUsersDeniedRequired = true;
                    }
                  }
                }
              }
              continue;
            }
            if (header.AceType != ACCESS_ALLOWED_ACE_TYPE || header.AceSize < 16)
              throw new IOException("Shared sandbox grants directory contains unsupported or malformed ACE type: " + header.AceType);
            IntPtr aceSid = new IntPtr(acePtr.ToInt64() + 8);
            if (!IsValidSid(aceSid))
              throw new IOException("Shared sandbox grants directory contains ACE with invalid SID");
            var acePrincipal = new SecurityIdentifier(aceSid);
            if (acePrincipal.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
                acePrincipal.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)) {
              continue;
            }
            if (acePrincipal.IsWellKnown(WellKnownSidType.CreatorOwnerSid)) {
              if ((header.AceFlags & INHERIT_ONLY_ACE) == 0) {
                throw new IOException("Shared sandbox grants directory grants non-inherit-only access to CREATOR OWNER");
              }
              continue;
            }
            uint rawMask = unchecked((uint)Marshal.ReadInt32(acePtr, 4));
            uint expandedMask = ExpandGenericFileRights(rawMask);
            bool inheritedByChildren = (header.AceFlags & (OBJECT_INHERIT_ACE_FLAG | CONTAINER_INHERIT_ACE_FLAG)) != 0;
            if (acePrincipal.IsWellKnown(WellKnownSidType.AuthenticatedUserSid)) {
              if (inheritedByChildren || (header.AceFlags & INHERIT_ONLY_ACE) != 0) {
                throw new IOException("Shared sandbox grants directory grants inheritable access to Authenticated Users");
              }
              if ((expandedMask & ~AUTH_USERS_STICKY_ALLOWED_MASK) != 0 || (rawMask & 0x50000000u) != 0) {
                throw new IOException("Shared sandbox grants directory grants disallowed rights to Authenticated Users: 0x" + rawMask.ToString("X8", CultureInfo.InvariantCulture));
              }
              if ((header.AceFlags & INHERITED_ACE) == 0) {
                authUsersNonInheritedMask |= expandedMask;
              }
              continue;
            }
            // Every other trustee (including any named standard account or group):
            // allow pure read-only inspection ACEs, and reject ANY write, create,
            // append, delete, change-permissions, take-ownership, generic-write,
            // generic-all, or inheritable-write bit!
            if ((expandedMask & SHARED_DIR_NON_ADMIN_MUTATE_MASK) != 0 || (rawMask & 0x50000000u) != 0) {
              throw new IOException("Shared sandbox grants directory grants mutating access to non-admin principal: " + acePrincipal.Value);
            }
          }
          if (authUsersDeniedRequired ||
              (authUsersNonInheritedMask & AUTH_USERS_STICKY_REQUIRED_MASK) != AUTH_USERS_STICKY_REQUIRED_MASK) {
            throw new IOException("Shared sandbox grants directory lacks required non-inherited Authenticated Users sticky rights (ListDirectory | CreateFiles | Traverse); administrator re-provisioning required");
          }
        } finally {
          if (sd != IntPtr.Zero) LocalFree(sd);
        }
      }
    }

    // Elevated/admin-only in-place upgrade of a verified admin/SYSTEM-owned
    // non-reparse pre-upgrade %ProgramData%\UnitFlow\grants directory whose
    // sticky DACL is otherwise valid and ONLY lacks FileSystemRights.ListDirectory
    // (0x001200A6 -> 0x001200A7). Applies BuildStickySharedGrantsDirSecurity()
    // directly to the pinned handle via Win32 SetSecurityInfo (no TOCTOU).
    static bool TryUpgradeLegacySharedGrantsDirectoryDacl(string grantsDir) {
      if (!IsCurrentProcessAdminOrSystem()) return false;
      using (SafeFileHandle handle = CreateFileW(
        grantsDir,
        READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero)) {
        if (handle.IsInvalid) return false;
        ByHandleFileInformation fileInfo;
        if (!GetFileInformationByHandle(handle, out fileInfo)) return false;
        if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return false;
        if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) return false;
        IntPtr ownerPtr, group, daclPtr, sacl, sd;
        uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
          out ownerPtr, out group, out daclPtr, out sacl, out sd);
        if (err != 0) return false;
        try {
          if (ownerPtr == IntPtr.Zero || !IsValidSid(ownerPtr)) return false;
          var dirOwner = new SecurityIdentifier(ownerPtr);
          bool trustedDirOwner =
            dirOwner.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
            dirOwner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid);
          if (!trustedDirOwner || daclPtr == IntPtr.Zero) return false;
          uint aceCount = GetAclAceCount(daclPtr);
          uint authUsersNonInheritedMask = 0;
          for (uint i = 0; i < aceCount; ++i) {
            IntPtr acePtr;
            if (!GetAce(daclPtr, i, out acePtr)) return false;
            AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
            if (header.AceType == ACCESS_DENIED_ACE_TYPE) {
              if (header.AceSize >= 16 && (header.AceFlags & INHERIT_ONLY_ACE) == 0) {
                IntPtr denySid = new IntPtr(acePtr.ToInt64() + 8);
                if (!IsValidSid(denySid)) return false;
                var denyPrincipal = new SecurityIdentifier(denySid);
                if (denyPrincipal.IsWellKnown(WellKnownSidType.AuthenticatedUserSid) ||
                    denyPrincipal.IsWellKnown(WellKnownSidType.WorldSid)) {
                  uint denyMask = ExpandGenericFileRights(unchecked((uint)Marshal.ReadInt32(acePtr, 4)));
                  if ((denyMask & AUTH_USERS_STICKY_REQUIRED_MASK) != 0) return false;
                }
              }
              continue;
            }
            if (header.AceType != ACCESS_ALLOWED_ACE_TYPE || header.AceSize < 16) return false;
            IntPtr aceSid = new IntPtr(acePtr.ToInt64() + 8);
            if (!IsValidSid(aceSid)) return false;
            var acePrincipal = new SecurityIdentifier(aceSid);
            if (acePrincipal.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
                acePrincipal.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)) {
              continue;
            }
            if (acePrincipal.IsWellKnown(WellKnownSidType.CreatorOwnerSid)) {
              if ((header.AceFlags & INHERIT_ONLY_ACE) == 0) return false;
              continue;
            }
            uint rawMask = unchecked((uint)Marshal.ReadInt32(acePtr, 4));
            uint expandedMask = ExpandGenericFileRights(rawMask);
            bool inheritedByChildren = (header.AceFlags & (OBJECT_INHERIT_ACE_FLAG | CONTAINER_INHERIT_ACE_FLAG)) != 0;
            if (acePrincipal.IsWellKnown(WellKnownSidType.AuthenticatedUserSid)) {
              if (inheritedByChildren || (header.AceFlags & INHERIT_ONLY_ACE) != 0) return false;
              if ((expandedMask & ~AUTH_USERS_STICKY_ALLOWED_MASK) != 0 || (rawMask & 0x50000000u) != 0) return false;
              if ((header.AceFlags & INHERITED_ACE) == 0) {
                authUsersNonInheritedMask |= expandedMask;
              }
              continue;
            }
            if ((expandedMask & SHARED_DIR_NON_ADMIN_MUTATE_MASK) != 0 || (rawMask & 0x50000000u) != 0) {
              return false;
            }
          }
          // Only auto-upgrade a genuine pre-upgrade sticky directory that already
          // granted CreateFiles | Traverse (0x22) and strictly lacked ListDirectory (0x1).
          if ((authUsersNonInheritedMask & 0x00000022u) != 0x00000022u ||
              (authUsersNonInheritedMask & 0x00000001u) != 0) {
            return false;
          }
        } finally {
          if (sd != IntPtr.Zero) LocalFree(sd);
        }
        DirectorySecurity upgraded = BuildStickySharedGrantsDirSecurity();
        byte[] sdBytes = upgraded.GetSecurityDescriptorBinaryForm();
        IntPtr upgradedSdPtr = Marshal.AllocHGlobal(sdBytes.Length);
        try {
          Marshal.Copy(sdBytes, 0, upgradedSdPtr, sdBytes.Length);
          bool daclPresent, daclDefaulted;
          IntPtr newDaclPtr;
          if (!GetSecurityDescriptorDacl(upgradedSdPtr, out daclPresent, out newDaclPtr, out daclDefaulted) ||
              !daclPresent || newDaclPtr == IntPtr.Zero) {
            return false;
          }
          uint setErr = SetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            IntPtr.Zero,
            IntPtr.Zero,
            newDaclPtr,
            IntPtr.Zero);
          return setErr == 0;
        } finally {
          Marshal.FreeHGlobal(upgradedSdPtr);
        }
      }
    }

    static void VerifyUserGrantsDirectorySecurity(string dir) {
      using (SafeFileHandle handle = CreateFileW(
        dir,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero)) {
        if (handle.IsInvalid) {
          int openErr = Marshal.GetLastWin32Error();
          throw new IOException("Failed to open user sandbox grants directory for security verification: " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
        }
        ByHandleFileInformation fileInfo;
        if (!GetFileInformationByHandle(handle, out fileInfo)) {
          int infoErr = Marshal.GetLastWin32Error();
          throw new IOException("Failed to inspect user sandbox grants directory attributes: " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
        }
        if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
          throw new IOException("Reparse point in user sandbox grants directory: " + dir);
        if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
          throw new IOException("User sandbox grants path is not a directory: " + dir);
        IntPtr ownerPtr, group, daclPtr, sacl, sd;
        uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
          out ownerPtr, out group, out daclPtr, out sacl, out sd);
        if (err != 0)
          throw new IOException("Failed to inspect user sandbox grants directory ACL: " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
        try {
          if (ownerPtr == IntPtr.Zero || !IsValidSid(ownerPtr))
            throw new IOException("User sandbox grants directory has invalid owner SID");
          SecurityIdentifier currentUserSid = WindowsIdentity.GetCurrent().User;
          var dirOwner = new SecurityIdentifier(ownerPtr);
          bool trustedOwner =
            dirOwner.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
            dirOwner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
            (currentUserSid != null && dirOwner.Equals(currentUserSid));
          if (!trustedOwner) {
            throw new IOException("User sandbox grants directory has untrusted owner: " + dirOwner.Value);
          }
          if (daclPtr == IntPtr.Zero)
            throw new IOException("User sandbox grants directory has untrusted NULL DACL");
          uint aceCount = GetAclAceCount(daclPtr);
          for (uint i = 0; i < aceCount; ++i) {
            IntPtr acePtr;
            if (!GetAce(daclPtr, i, out acePtr)) {
              int aceErr = Marshal.GetLastWin32Error();
              throw new IOException("Failed to inspect ACE in user sandbox grants directory DACL: " + new Win32Exception(aceErr).Message, new Win32Exception(aceErr));
            }
            AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
            if (header.AceType == ACCESS_DENIED_ACE_TYPE) continue;
            if (header.AceType != ACCESS_ALLOWED_ACE_TYPE || header.AceSize < 16)
              throw new IOException("User sandbox grants directory contains unsupported or malformed ACE type: " + header.AceType);
            IntPtr aceSid = new IntPtr(acePtr.ToInt64() + 8);
            if (!IsValidSid(aceSid))
              throw new IOException("User sandbox grants directory contains ACE with invalid SID");
            var acePrincipal = new SecurityIdentifier(aceSid);
            if (acePrincipal.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
                acePrincipal.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
                (currentUserSid != null && acePrincipal.Equals(currentUserSid))) {
              continue;
            }
            if (acePrincipal.IsWellKnown(WellKnownSidType.CreatorOwnerSid) &&
                (header.AceFlags & INHERIT_ONLY_ACE) != 0) {
              continue;
            }
            uint rawMask = unchecked((uint)Marshal.ReadInt32(acePtr, 4));
            uint expandedMask = ExpandGenericFileRights(rawMask);
            if ((expandedMask & SHARED_DIR_NON_ADMIN_MUTATE_MASK) != 0 || (rawMask & 0x50000000u) != 0) {
              throw new IOException("User sandbox grants directory grants write/modify/delete/admin access to untrusted principal: " + acePrincipal.Value);
            }
          }
        } finally {
          if (sd != IntPtr.Zero) LocalFree(sd);
        }
      }
    }

    static bool IsTrustedStateSid(SecurityIdentifier candidate, List<SecurityIdentifier> trustedSids) {
      if (candidate == null || trustedSids == null) return false;
      for (int i = 0; i < trustedSids.Count; ++i) {
        if (trustedSids[i] != null && candidate.Equals(trustedSids[i])) return true;
      }
      return false;
    }

    static readonly FileSystemRights AUTHORIZED_USER_STATE_FILE_RIGHTS =
      FileSystemRights.Read | FileSystemRights.Write | FileSystemRights.ReadPermissions |
      FileSystemRights.Delete | FileSystemRights.Synchronize;

    const int ERROR_NONE_MAPPED = 1332;

    // Return true strictly for S-1-5-21-* / S-1-12-1-* domain/local/Entra account SIDs (NOT
    // well-known S-1-1-*/S-1-5-18/19/20/32-*, logon S-1-5-5-*, service
    // S-1-5-80-*, or AppContainer/capability S-1-15-* SIDs). Microsoft documents
    // LookupAccountSidW may return ERROR_NONE_MAPPED (1332) on a domain/network
    // timeout; during strict ACL publication we MUST fail closed rather than
    // silently omitting an authorized domain user from the published DACL!
    static bool IsDomainOrAccountSid(SecurityIdentifier sid) {
      if (sid == null) return false;
      string val = sid.Value;
      return !String.IsNullOrEmpty(val) &&
        (val.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) ||
         val.StartsWith("S-1-12-1-", StringComparison.OrdinalIgnoreCase));
    }

    static bool IsDomainOrAccountSid(IntPtr sidPtr) {
      if (sidPtr == IntPtr.Zero || !IsValidSid(sidPtr)) return false;
      return IsDomainOrAccountSid(new SecurityIdentifier(sidPtr));
    }

    // Resolve an account SID's SID_NAME_USE via LookupAccountSidW.
    // Returns false ONLY on definitive unmapped/deleted SID (ERROR_NONE_MAPPED = 1332)
    // or invalid SID; ALWAYS propagates transient Win32 errors (ERROR_ACCESS_DENIED = 5,
    // RPC_S_SERVER_UNAVAILABLE = 1722, etc.) as UnauthorizedAccessException / IOException
    // so authorized workspace users are never silently omitted from published state files.
    static bool TryLookupSidNameUse(IntPtr sidPtr, out int sidUse) {
      sidUse = 0;
      if (sidPtr == IntPtr.Zero || !IsValidSid(sidPtr)) return false;
      uint nameLen = 256;
      uint domainLen = 256;
      var name = new StringBuilder((int)nameLen);
      var domain = new StringBuilder((int)domainLen);
      if (LookupAccountSidW(null, sidPtr, name, ref nameLen, domain, ref domainLen, out sidUse)) {
        return true;
      }
      int err = Marshal.GetLastWin32Error();
      if (err == 122 && nameLen > 0 && nameLen <= 4096 && domainLen > 0 && domainLen <= 4096) {
        name = new StringBuilder((int)nameLen);
        domain = new StringBuilder((int)domainLen);
        if (LookupAccountSidW(null, sidPtr, name, ref nameLen, domain, ref domainLen, out sidUse)) {
          return true;
        }
        err = Marshal.GetLastWin32Error();
      }
      sidUse = 0;
      if (err == ERROR_NONE_MAPPED) {
        return false;
      }
      if (err == 5) {
        throw new UnauthorizedAccessException("Access denied resolving account SID via LookupAccountSidW");
      }
      throw new IOException("Transient LookupAccountSidW error resolving account SID: " + new Win32Exception(err).Message, new Win32Exception(err));
    }

    static bool TryLookupSidNameUse(IntPtr sidPtr, out int sidUse, bool failClosedOnUnmappedDomainSid) {
      if (TryLookupSidNameUse(sidPtr, out sidUse)) return true;
      if (failClosedOnUnmappedDomainSid && IsDomainOrAccountSid(sidPtr)) {
        throw new IOException("LookupAccountSidW returned ERROR_NONE_MAPPED (1332) for domain/account SID during strict ACL publication; failing closed to avoid omitting an authorized user");
      }
      return false;
    }

    static bool IsIndividualUserAccountSid(IntPtr sidPtr, bool failClosedOnUnmappedDomainSid) {
      int sidUse;
      return TryLookupSidNameUse(sidPtr, out sidUse, failClosedOnUnmappedDomainSid) && sidUse == SID_NAME_USE_USER;
    }

    static bool IsIndividualUserAccountSid(IntPtr sidPtr) {
      return IsIndividualUserAccountSid(sidPtr, false);
    }

    static bool IsIndividualUserAccountSid(SecurityIdentifier sid, bool failClosedOnUnmappedDomainSid) {
      if (sid == null || IsBroadUntrustedPrincipal(sid)) return false;
      using (var r = new Resources()) {
        return IsIndividualUserAccountSid(r.Sid(sid), failClosedOnUnmappedDomainSid);
      }
    }

    static bool IsIndividualUserAccountSid(SecurityIdentifier sid) {
      if (sid == null || IsBroadUntrustedPrincipal(sid)) return false;
      using (var r = new Resources()) {
        return IsIndividualUserAccountSid(r.Sid(sid));
      }
    }

    // Return true ONLY when sid is LocalSystemSid, BuiltinAdministratorsSid, or
    // a verified non-broad individual user account (LookupAccountSidW -> SidTypeUser).
    // A named domain/local group, alias, well-known group, or unresolvable SID
    // owning a workspace MUST NEVER be added to TrustedStateSids or granted
    // FullControl (or any ACE) on machine-wide state files.
    static bool IsTrustedWorkspaceOwnerSid(SecurityIdentifier sid) {
      if (sid == null || IsBroadUntrustedPrincipal(sid)) return false;
      if (sid.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
          sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)) {
        return true;
      }
      return IsIndividualUserAccountSid(sid);
    }

    static bool IsTrustedWorkspaceOwnerSid(SecurityIdentifier sid, bool failClosedOnUnmappedDomainSid) {
      if (sid == null || IsBroadUntrustedPrincipal(sid)) return false;
      if (sid.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
          sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)) {
        return true;
      }
      return IsIndividualUserAccountSid(sid, failClosedOnUnmappedDomainSid);
    }

    // Return true ONLY when aceSid is provably a strictly different individual
    // user account (LookupAccountSidW -> SidTypeUser && !EqualSid(aceSid, candidatePtr)
    // && not a broad well-known principal).
    // - When propagateTransientErrors == true (strict state-file ACL publication):
    //   DO NOT catch/swallow IOException or UnauthorizedAccessException from
    //   TryLookupSidNameUse, and treat ERROR_NONE_MAPPED (1332) on S-1-5-21-*
    //   domain/account SIDs as transient IOException so an authorized user is
    //   NEVER silently omitted from a newly published state-file DACL!
    // - When propagateTransientErrors == false (trust check on existing state file):
    //   conservatively return false on lookup errors so untrusted state fails closed!
    static bool IsProvablyDifferentIndividualUserSid(IntPtr aceSid, IntPtr candidatePtr, bool propagateTransientErrors = false, HashSet<string> knownActiveSandboxSids = null) {
      if (aceSid == IntPtr.Zero || candidatePtr == IntPtr.Zero || !IsValidSid(aceSid)) return false;
      if (EqualSid(aceSid, candidatePtr)) return false;
      var acePrincipal = new SecurityIdentifier(aceSid);
      if (IsBroadUntrustedPrincipal(acePrincipal)) return false;
      if (knownActiveSandboxSids != null &&
          !IsBroadAppContainerOrUntrustedSid(acePrincipal) &&
          knownActiveSandboxSids.Contains(acePrincipal.Value)) {
        return true;
      }
      if (propagateTransientErrors) {
        return IsIndividualUserAccountSid(aceSid, true);
      }
      try {
        return IsIndividualUserAccountSid(aceSid, false);
      } catch (IOException) {
        return false;
      } catch (UnauthorizedAccessException) {
        return false;
      }
    }

    // Inspect workspacePath's own DACL to determine whether candidateSid is an
    // individual user explicitly authorized on the workspace (e.g. legitimate
    // User B granted access on User A's workspace) with NO potentially matching
    // Deny ACE. Any AccessDenied ACE targeting candidateSid, a broad well-known
    // SID, a named local/domain group, or any SID not provably a different
    // individual SidTypeUser account fails closed returning false.
    // Transient Win32 access/I/O errors (anything other than definitive missing
    // path 2/3/123) propagate as UnauthorizedAccessException / IOException so
    // callers never discard a live cross-account record on a transient ACL error!
    // When propagateTransientErrors == true (strict ACL publication), transient
    // LookupAccountSidW failures (and ERROR_NONE_MAPPED on S-1-5-21-* SIDs) on
    // earlier DENY ACEs also propagate fail-closed instead of omitting User B,
    // while verified active UnitFlow sandbox/restricted SIDs in
    // knownActiveSandboxSids are cleanly skipped.
    static bool WorkspaceAuthorizesUserSid(string workspacePath, SecurityIdentifier candidateSid, bool propagateTransientErrors = false, HashSet<string> knownActiveSandboxSids = null) {
      if (String.IsNullOrEmpty(workspacePath) || candidateSid == null) return false;
      if (IsBroadUntrustedPrincipal(candidateSid)) return false;
      using (SafeFileHandle probeHandle = CreateFileW(
        workspacePath,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero)) {
        if (probeHandle.IsInvalid) {
          int openErr = Marshal.GetLastWin32Error();
          if (IsDefinitiveMissingPathError(openErr)) return false;
          if (openErr == 5)
            throw new UnauthorizedAccessException("Access denied inspecting workspace ACL authorization on " + workspacePath);
          throw new IOException("Transient error inspecting workspace attributes on " + workspacePath + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
        }
        ByHandleFileInformation probeInfo;
        if (!GetFileInformationByHandle(probeHandle, out probeInfo)) {
          int infoErr = Marshal.GetLastWin32Error();
          if (IsDefinitiveMissingPathError(infoErr)) return false;
          if (infoErr == 5)
            throw new UnauthorizedAccessException("Access denied reading workspace attributes on " + workspacePath);
          throw new IOException("Transient error reading workspace attributes on " + workspacePath + ": " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
        }
        if ((probeInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return false;
      }
      IntPtr owner, group, daclPtr, sacl, sd;
      uint err = GetNamedSecurityInfoW(workspacePath, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
        out owner, out group, out daclPtr, out sacl, out sd);
      if (err != 0) {
        if (IsDefinitiveMissingPathError((int)err)) return false;
        if (err == 5)
          throw new UnauthorizedAccessException("Access denied reading workspace DACL on " + workspacePath);
        throw new IOException("Transient error reading workspace DACL on " + workspacePath + ": " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      }
      try {
        if (daclPtr == IntPtr.Zero) return false;
        uint requiredMask = ExpandGenericFileRights(unchecked((uint)FileSystemRights.ReadAndExecute));
        uint granted = 0;
        using (var r = new Resources()) {
          IntPtr candidatePtr = r.Sid(candidateSid);
          if (!IsIndividualUserAccountSid(candidatePtr, propagateTransientErrors)) return false;
          uint aceCount = GetAclAceCount(daclPtr);
          for (uint i = 0; i < aceCount; ++i) {
            IntPtr acePtr;
            if (!GetAce(daclPtr, i, out acePtr)) {
              int aceErr = Marshal.GetLastWin32Error();
              throw new IOException("Failed to inspect workspace DACL ACE on " + workspacePath + ": " + new Win32Exception(aceErr).Message, new Win32Exception(aceErr));
            }
            AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
            if ((header.AceFlags & INHERIT_ONLY_ACE) != 0) continue;
            if (header.AceSize < 16) return false;
            IntPtr aceSid = new IntPtr(acePtr.ToInt64() + 8);
            if (!IsValidSid(aceSid)) return false;
            uint aceMask = ExpandGenericFileRights(unchecked((uint)Marshal.ReadInt32(acePtr, 4)));
            if (header.AceType == ACCESS_DENIED_ACE_TYPE) {
              if ((aceMask & (requiredMask & ~granted)) != 0 &&
                  !IsProvablyDifferentIndividualUserSid(aceSid, candidatePtr, propagateTransientErrors, knownActiveSandboxSids)) {
                return false;
              }
            } else if (header.AceType == ACCESS_ALLOWED_ACE_TYPE) {
              if (EqualSid(aceSid, candidatePtr)) {
                granted |= aceMask;
                if ((granted & requiredMask) == requiredMask) return true;
              }
            } else {
              return false;
            }
          }
        }
        return (granted & requiredMask) == requiredMask;
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    // Handle-based authorization check directly on a live pinned workspaceHandle
    // (opened via OpenHandleByNtfsFileId) reading OWNER + DACL via GetSecurityInfo
    // so multi-account workspace renames (where oldPath is missing or replaced by
    // a junction) still validate authorized User B's state-file ACEs accurately!
    static bool WorkspaceAuthorizesUserSidOnHandle(SafeFileHandle workspaceHandle, SecurityIdentifier candidateSid, bool propagateTransientErrors = false, HashSet<string> knownActiveSandboxSids = null) {
      if (workspaceHandle == null || workspaceHandle.IsInvalid || candidateSid == null) return false;
      if (IsBroadUntrustedPrincipal(candidateSid)) return false;
      ByHandleFileInformation info;
      if (!GetFileInformationByHandle(workspaceHandle, out info)) {
        int infoErr = Marshal.GetLastWin32Error();
        if (infoErr == 5)
          throw new UnauthorizedAccessException("Access denied reading pinned workspace handle attributes");
        throw new IOException("Transient error reading pinned workspace handle attributes: " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
      }
      if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return false;
      IntPtr ownerPtr, group, daclPtr, sacl, sd;
      uint err = GetSecurityInfo(workspaceHandle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        out ownerPtr, out group, out daclPtr, out sacl, out sd);
      if (err != 0) {
        if (err == 5)
          throw new UnauthorizedAccessException("Access denied reading pinned workspace handle security descriptor");
        throw new IOException("Transient error reading pinned workspace handle security descriptor: " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      }
      try {
        using (var r = new Resources()) {
          IntPtr candidatePtr = r.Sid(candidateSid);
          if (!IsIndividualUserAccountSid(candidatePtr, propagateTransientErrors)) return false;
          if (ownerPtr != IntPtr.Zero && IsValidSid(ownerPtr) && EqualSid(ownerPtr, candidatePtr)) {
            return true;
          }
          if (daclPtr == IntPtr.Zero) return false;
          uint requiredMask = ExpandGenericFileRights(unchecked((uint)FileSystemRights.ReadAndExecute));
          uint granted = 0;
          uint aceCount = GetAclAceCount(daclPtr);
          for (uint i = 0; i < aceCount; ++i) {
            IntPtr acePtr;
            if (!GetAce(daclPtr, i, out acePtr)) {
              int aceErr = Marshal.GetLastWin32Error();
              throw new IOException("Failed to inspect pinned workspace handle DACL ACE: " + new Win32Exception(aceErr).Message, new Win32Exception(aceErr));
            }
            AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
            if ((header.AceFlags & INHERIT_ONLY_ACE) != 0) continue;
            if (header.AceSize < 16) return false;
            IntPtr aceSid = new IntPtr(acePtr.ToInt64() + 8);
            if (!IsValidSid(aceSid)) return false;
            uint aceMask = ExpandGenericFileRights(unchecked((uint)Marshal.ReadInt32(acePtr, 4)));
            if (header.AceType == ACCESS_DENIED_ACE_TYPE) {
              if ((aceMask & (requiredMask & ~granted)) != 0 &&
                  !IsProvablyDifferentIndividualUserSid(aceSid, candidatePtr, propagateTransientErrors, knownActiveSandboxSids)) {
                return false;
              }
            } else if (header.AceType == ACCESS_ALLOWED_ACE_TYPE) {
              if (EqualSid(aceSid, candidatePtr)) {
                granted |= aceMask;
                if ((granted & requiredMask) == requiredMask) return true;
              }
            } else {
              return false;
            }
          }
          return (granted & requiredMask) == requiredMask;
        }
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    // Enumerate non-broad individual user SIDs (SidTypeUser) explicitly granted
    // access in workspacePath's DACL that pass WorkspaceAuthorizesUserSid so
    // machine-wide %ProgramData%\UnitFlow\grants state files support symmetric
    // cross-account joining whether Owner A or User B launches first.
    // Verified active UnitFlow sandbox/restricted SIDs in knownActiveSandboxSids
    // (from trusted loaded shared-state holders + own active .acl journals) are
    // cleanly skipped so synthetic S-1-5-21-* restricted-token SIDs never block
    // overlapping launches, while unknown S-1-5-21-* domain/account SIDs returning
    // ERROR_NONE_MAPPED (1332) or transient LookupAccountSidW failures still fail closed!
    static List<SecurityIdentifier> EnumerateWorkspaceAuthorizedUserSids(string workspacePath, HashSet<string> knownActiveSandboxSids = null) {
      var authorized = new List<SecurityIdentifier>();
      if (String.IsNullOrEmpty(workspacePath)) return authorized;
      using (SafeFileHandle handle = CreateFileW(
        workspacePath,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero)) {
        if (handle.IsInvalid) {
          int openErr = Marshal.GetLastWin32Error();
          if (IsDefinitiveMissingPathError(openErr)) return authorized;
          if (openErr == 5)
            throw new UnauthorizedAccessException("Access denied opening workspace for authorized user enumeration on " + workspacePath);
          throw new IOException("Transient error opening workspace for authorized user enumeration on " + workspacePath + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
        }
        ByHandleFileInformation fileInfo;
        if (!GetFileInformationByHandle(handle, out fileInfo)) {
          int infoErr = Marshal.GetLastWin32Error();
          if (IsDefinitiveMissingPathError(infoErr)) return authorized;
          if (infoErr == 5)
            throw new UnauthorizedAccessException("Access denied reading workspace attributes for authorized user enumeration on " + workspacePath);
          throw new IOException("Transient error reading workspace attributes for authorized user enumeration on " + workspacePath + ": " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
        }
        if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return authorized;
        IntPtr owner, group, daclPtr, sacl, sd;
        uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
          out owner, out group, out daclPtr, out sacl, out sd);
        if (err != 0) {
          if (err == 5)
            throw new UnauthorizedAccessException("Access denied reading workspace DACL for authorized user enumeration on " + workspacePath);
          throw new IOException("Transient error reading workspace DACL for authorized user enumeration on " + workspacePath + ": " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
        }
        try {
          if (daclPtr == IntPtr.Zero) return authorized;
          var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
          uint aceCount = GetAclAceCount(daclPtr);
          for (uint i = 0; i < aceCount; ++i) {
            IntPtr acePtr;
            if (!GetAce(daclPtr, i, out acePtr)) {
              int aceErr = Marshal.GetLastWin32Error();
              throw new IOException("Failed to inspect workspace DACL ACE during authorized user enumeration on " + workspacePath + ": " + new Win32Exception(aceErr).Message, new Win32Exception(aceErr));
            }
            AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
            if ((header.AceFlags & INHERIT_ONLY_ACE) != 0) continue;
            if (header.AceType != ACCESS_ALLOWED_ACE_TYPE || header.AceSize < 16) continue;
            IntPtr aceSid = new IntPtr(acePtr.ToInt64() + 8);
            if (!IsValidSid(aceSid)) continue;
            var acePrincipal = new SecurityIdentifier(aceSid);
            if (acePrincipal.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
                acePrincipal.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
                acePrincipal.IsWellKnown(WellKnownSidType.CreatorOwnerSid) ||
                IsBroadUntrustedPrincipal(acePrincipal)) {
              continue;
            }
            if (!seen.Add(acePrincipal.Value)) continue;
            if (knownActiveSandboxSids != null &&
                !IsBroadAppContainerOrUntrustedSid(acePrincipal) &&
                knownActiveSandboxSids.Contains(acePrincipal.Value)) {
              continue;
            }
            if (!IsIndividualUserAccountSid(aceSid, true)) continue;
            if (WorkspaceAuthorizesUserSid(workspacePath, acePrincipal, true, knownActiveSandboxSids)) {
              authorized.Add(acePrincipal);
            }
          }
        } finally {
          if (sd != IntPtr.Zero) LocalFree(sd);
        }
      }
      return authorized;
    }

    static List<SecurityIdentifier> EnumerateWorkspaceAuthorizedUserSidsOnHandle(SafeFileHandle workspaceHandle, HashSet<string> knownActiveSandboxSids = null) {
      var authorized = new List<SecurityIdentifier>();
      if (workspaceHandle == null || workspaceHandle.IsInvalid) return authorized;
      ByHandleFileInformation fileInfo;
      if (!GetFileInformationByHandle(workspaceHandle, out fileInfo)) {
        int infoErr = Marshal.GetLastWin32Error();
        if (infoErr == 5)
          throw new UnauthorizedAccessException("Access denied reading pinned workspace handle attributes for authorized user enumeration");
        throw new IOException("Transient error reading pinned workspace handle attributes for authorized user enumeration: " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
      }
      if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return authorized;
      IntPtr owner, group, daclPtr, sacl, sd;
      uint err = GetSecurityInfo(workspaceHandle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
        out owner, out group, out daclPtr, out sacl, out sd);
      if (err != 0) {
        if (err == 5)
          throw new UnauthorizedAccessException("Access denied reading pinned workspace handle DACL for authorized user enumeration");
        throw new IOException("Transient error reading pinned workspace handle DACL for authorized user enumeration: " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      }
      try {
        if (daclPtr == IntPtr.Zero) return authorized;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        uint aceCount = GetAclAceCount(daclPtr);
        for (uint i = 0; i < aceCount; ++i) {
          IntPtr acePtr;
          if (!GetAce(daclPtr, i, out acePtr)) {
            int aceErr = Marshal.GetLastWin32Error();
            throw new IOException("Failed to inspect pinned workspace handle DACL ACE during authorized user enumeration: " + new Win32Exception(aceErr).Message, new Win32Exception(aceErr));
          }
          AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
          if ((header.AceFlags & INHERIT_ONLY_ACE) != 0) continue;
          if (header.AceType != ACCESS_ALLOWED_ACE_TYPE || header.AceSize < 16) continue;
          IntPtr aceSid = new IntPtr(acePtr.ToInt64() + 8);
          if (!IsValidSid(aceSid)) continue;
          var acePrincipal = new SecurityIdentifier(aceSid);
          if (acePrincipal.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
              acePrincipal.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
              acePrincipal.IsWellKnown(WellKnownSidType.CreatorOwnerSid) ||
              IsBroadUntrustedPrincipal(acePrincipal)) {
            continue;
          }
          if (!seen.Add(acePrincipal.Value)) continue;
          if (knownActiveSandboxSids != null &&
              !IsBroadAppContainerOrUntrustedSid(acePrincipal) &&
              knownActiveSandboxSids.Contains(acePrincipal.Value)) {
            continue;
          }
          if (!IsIndividualUserAccountSid(aceSid, true)) continue;
          if (WorkspaceAuthorizesUserSidOnHandle(workspaceHandle, acePrincipal, true, knownActiveSandboxSids)) {
            authorized.Add(acePrincipal);
          }
        }
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
      return authorized;
    }

    static void AddAuthorizedWorkspaceUserStateRules(FileSecurity fileSecurity, string workspacePath, SecurityIdentifier workspaceOwnerSid, HashSet<string> knownActiveSandboxSids = null) {
      if (fileSecurity == null || String.IsNullOrEmpty(workspacePath)) return;
      var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
      var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
      List<SecurityIdentifier> authorizedUsers = EnumerateWorkspaceAuthorizedUserSids(workspacePath, knownActiveSandboxSids);
      for (int i = 0; i < authorizedUsers.Count; ++i) {
        SecurityIdentifier sid = authorizedUsers[i];
        if (sid == null || IsBroadUntrustedPrincipal(sid)) continue;
        if (sid.Equals(systemSid) || sid.Equals(adminsSid)) continue;
        if (workspaceOwnerSid != null && IsTrustedWorkspaceOwnerSid(workspaceOwnerSid, true) && sid.Equals(workspaceOwnerSid)) continue;
        fileSecurity.AddAccessRule(new FileSystemAccessRule(
          sid,
          AUTHORIZED_USER_STATE_FILE_RIGHTS,
          AccessControlType.Allow));
      }
    }

    static void AddAuthorizedWorkspaceUserStateRulesOnHandle(FileSecurity fileSecurity, SafeFileHandle workspaceHandle, SecurityIdentifier workspaceOwnerSid, HashSet<string> knownActiveSandboxSids = null) {
      if (fileSecurity == null || workspaceHandle == null || workspaceHandle.IsInvalid) return;
      var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
      var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
      List<SecurityIdentifier> authorizedUsers = EnumerateWorkspaceAuthorizedUserSidsOnHandle(workspaceHandle, knownActiveSandboxSids);
      for (int i = 0; i < authorizedUsers.Count; ++i) {
        SecurityIdentifier sid = authorizedUsers[i];
        if (sid == null || IsBroadUntrustedPrincipal(sid)) continue;
        if (sid.Equals(systemSid) || sid.Equals(adminsSid)) continue;
        if (workspaceOwnerSid != null && IsTrustedWorkspaceOwnerSid(workspaceOwnerSid, true) && sid.Equals(workspaceOwnerSid)) continue;
        fileSecurity.AddAccessRule(new FileSystemAccessRule(
          sid,
          AUTHORIZED_USER_STATE_FILE_RIGHTS,
          AccessControlType.Allow));
      }
    }

    // Phase 1 pre-read gate for orphan sweeps where workspaceOwner is not yet known:
    // verify non-reparse regular file, bounded size (<= 1 MiB), non-NULL DACL,
    // non-broad owner (deferring non-admin User B owner validation in machine-wide
    // %ProgramData%\UnitFlow\grants to Phase 2 VerifyTrustedSharedStateFile after
    // resolving state.CanonicalPath), and zero broad untrusted write ACEs.
    static void VerifyPreReadSharedStateFile(string file) {
      FileAttributes attrs = File.GetAttributes(file);
      if ((attrs & FileAttributes.ReparsePoint) != 0)
        throw new IOException("Reparse point in shared sandbox state");
      if ((attrs & FileAttributes.Directory) != 0)
        throw new IOException("Shared sandbox state path is a directory");
      var fi = new FileInfo(file);
      if (fi.Length > MAX_SHARED_STATE_BYTES)
        throw new IOException("Shared sandbox state file exceeds maximum size");
      SecurityIdentifier currentUserSid = CurrentUserSid();
      IntPtr ownerPtr, group, daclPtr, sacl, sd;
      uint err = GetNamedSecurityInfoW(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        out ownerPtr, out group, out daclPtr, out sacl, out sd);
      if (err != 0) {
        if (err == 2)
          throw new FileNotFoundException("Shared sandbox state file not found: " + file, file);
        if (err == 3)
          throw new DirectoryNotFoundException("Shared sandbox state directory not found: " + file);
        if (err == 5)
          throw new UnauthorizedAccessException("Access denied inspecting shared sandbox state file security: " + file);
        throw new IOException("Failed to inspect shared sandbox state file security: " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      }
      try {
        if (ownerPtr == IntPtr.Zero || !IsValidSid(ownerPtr))
          throw new IOException("Shared sandbox state file has invalid owner SID");
        var fileOwner = new SecurityIdentifier(ownerPtr);
        if (IsBroadUntrustedPrincipal(fileOwner))
          throw new IOException("Untrusted broad shared sandbox state file owner: " + fileOwner.Value);
        if (IsPathInUserGrantsDirectory(file)) {
          if (!IsTrustedOwnerOrWriterSid(fileOwner, currentUserSid, null))
            throw new IOException("Untrusted shared sandbox state file owner: " + fileOwner.Value);
        }
        if (daclPtr == IntPtr.Zero)
          throw new IOException("Shared sandbox state file has untrusted NULL DACL");
        uint aceCount = GetAclAceCount(daclPtr);
        for (uint i = 0; i < aceCount; ++i) {
          IntPtr acePtr;
          if (!GetAce(daclPtr, i, out acePtr))
            throw new IOException("Failed to inspect ACE in shared sandbox state file DACL");
          AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
          if (header.AceType == ACCESS_DENIED_ACE_TYPE) continue;
          if (header.AceType != ACCESS_ALLOWED_ACE_TYPE || header.AceSize < 16)
            throw new IOException("Shared sandbox state file contains unsupported or malformed ACE type: " + header.AceType);
          IntPtr aceSid = new IntPtr(acePtr.ToInt64() + 8);
          if (!IsValidSid(aceSid))
            throw new IOException("Shared sandbox state file contains ACE with invalid SID");
          uint rawMask = unchecked((uint)Marshal.ReadInt32(acePtr, 4));
          uint expandedMask = ExpandGenericFileRights(rawMask);
          var acePrincipal = new SecurityIdentifier(aceSid);
          if (acePrincipal.Equals(OwnerRightsSid)) {
            if ((expandedMask & ~AUTHORIZED_USER_STATE_FILE_MASK) != 0 ||
                (expandedMask & STATE_NON_OWNER_FORBIDDEN_MASK) != 0 ||
                (rawMask & 0x10000000u) != 0) {
              throw new IOException("Shared sandbox state file grants disallowed OWNER RIGHTS (S-1-3-4) permissions");
            }
            continue;
          }
          if ((expandedMask & (STATE_WRITE_MODIFY_MASK | STATE_NON_OWNER_FORBIDDEN_MASK)) == 0) continue;
          if (IsBroadUntrustedPrincipal(acePrincipal)) {
            throw new IOException("Shared sandbox state file grants write/modify access to untrusted principal: " + acePrincipal.Value);
          }
        }
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    static void VerifyTrustedSharedStateFile(string file, SecurityIdentifier workspaceOwnerSid) {
      VerifyTrustedSharedStateFile(file, workspaceOwnerSid, null);
    }

    static void VerifyTrustedSharedStateFile(string file, SecurityIdentifier workspaceOwnerSid, string workspacePath) {
      if ((File.GetAttributes(file) & FileAttributes.ReparsePoint) != 0)
        throw new IOException("Reparse point in shared sandbox state");
      SecurityIdentifier currentUserSid = CurrentUserSid();
      List<SecurityIdentifier> trustedSids = TrustedStateSids(workspaceOwnerSid);
      bool trustedWorkspaceOwner = IsTrustedWorkspaceOwnerSid(workspaceOwnerSid);
      bool inUserDir = IsPathInUserGrantsDirectory(file);
      IntPtr ownerPtr, group, daclPtr, sacl, sd;
      uint err = GetNamedSecurityInfoW(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        out ownerPtr, out group, out daclPtr, out sacl, out sd);
      if (err != 0) {
        if (err == 5)
          throw new UnauthorizedAccessException("Access denied inspecting shared sandbox state file security: " + file);
        throw new IOException("Failed to inspect shared sandbox state file security: " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      }
      try {
        if (ownerPtr == IntPtr.Zero || !IsValidSid(ownerPtr))
          throw new IOException("Shared sandbox state file has invalid owner SID");
        var fileOwner = new SecurityIdentifier(ownerPtr);
        bool ownerAuthorizedByWorkspace = false;
        if (!IsTrustedOwnerOrWriterSid(fileOwner, currentUserSid, workspaceOwnerSid)) {
          if (String.IsNullOrEmpty(workspacePath) || !WorkspaceAuthorizesUserSid(workspacePath, fileOwner)) {
            throw new IOException("Untrusted shared sandbox state file owner: " + fileOwner.Value);
          }
          ownerAuthorizedByWorkspace = true;
        } else if (!IsTrustedStateSid(fileOwner, trustedSids)) {
          throw new IOException("Untrusted shared sandbox state file owner: " + fileOwner.Value);
        }
        bool fileOwnerIsPrivileged =
          fileOwner.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
          fileOwner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
          (trustedWorkspaceOwner && workspaceOwnerSid != null && fileOwner.Equals(workspaceOwnerSid));
        if (daclPtr == IntPtr.Zero)
          throw new IOException("Shared sandbox state file has untrusted NULL DACL");
        uint aceCount = GetAclAceCount(daclPtr);
        bool hasRestrictiveOwnerRightsAce = false;
        for (uint i = 0; i < aceCount; ++i) {
          IntPtr acePtr;
          if (!GetAce(daclPtr, i, out acePtr))
            throw new IOException("Failed to inspect ACE in shared sandbox state file DACL");
          AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
          if (header.AceType == ACCESS_DENIED_ACE_TYPE) continue;
          if (header.AceType != ACCESS_ALLOWED_ACE_TYPE || header.AceSize < 16)
            throw new IOException("Shared sandbox state file contains unsupported or malformed ACE type: " + header.AceType);
          IntPtr aceSid = new IntPtr(acePtr.ToInt64() + 8);
          if (!IsValidSid(aceSid))
            throw new IOException("Shared sandbox state file contains ACE with invalid SID");
          uint rawMask = unchecked((uint)Marshal.ReadInt32(acePtr, 4));
          uint expandedMask = ExpandGenericFileRights(rawMask);
          var acePrincipal = new SecurityIdentifier(aceSid);
          if (acePrincipal.Equals(OwnerRightsSid)) {
            if ((expandedMask & ~AUTHORIZED_USER_STATE_FILE_MASK) != 0 ||
                (expandedMask & STATE_NON_OWNER_FORBIDDEN_MASK) != 0 ||
                (rawMask & 0x10000000u) != 0) {
              throw new IOException("Shared sandbox state file grants privileged DACL/ownership rights via OWNER RIGHTS (S-1-3-4)");
            }
            if ((header.AceFlags & INHERIT_ONLY_ACE) == 0) {
              hasRestrictiveOwnerRightsAce = true;
            }
            continue;
          }
          if ((expandedMask & (STATE_WRITE_MODIFY_MASK | STATE_NON_OWNER_FORBIDDEN_MASK)) == 0) continue;
          if (IsBroadUntrustedPrincipal(acePrincipal) ||
              !IsTrustedOwnerOrWriterSid(acePrincipal, currentUserSid, workspaceOwnerSid)) {
            bool authorizedCrossAccountWriter =
              !IsBroadUntrustedPrincipal(acePrincipal) &&
              ((ownerAuthorizedByWorkspace && acePrincipal.Equals(fileOwner)) ||
               (!String.IsNullOrEmpty(workspacePath) && WorkspaceAuthorizesUserSid(workspacePath, acePrincipal)));
            if (!authorizedCrossAccountWriter) {
              throw new IOException("Shared sandbox state file grants write/modify access to untrusted principal: " + acePrincipal.Value);
            }
          } else if (!IsTrustedStateSid(acePrincipal, trustedSids)) {
            throw new IOException("Shared sandbox state file grants write/modify access to untrusted principal: " + acePrincipal.Value);
          }
          bool isPrivilegedPrincipal =
            acePrincipal.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
            acePrincipal.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
            (trustedWorkspaceOwner && workspaceOwnerSid != null && acePrincipal.Equals(workspaceOwnerSid));
          if (!inUserDir && workspaceOwnerSid != null && !isPrivilegedPrincipal &&
              (expandedMask & STATE_NON_OWNER_FORBIDDEN_MASK) != 0) {
            throw new IOException("Shared sandbox state file grants privileged DACL/ownership rights to non-owner principal: " + acePrincipal.Value);
          }
        }
        if (!inUserDir && !fileOwnerIsPrivileged && !hasRestrictiveOwnerRightsAce) {
          throw new IOException("Shared sandbox state file owned by non-owner principal lacks restrictive OWNER RIGHTS (S-1-3-4) ACE: " + fileOwner.Value);
        }
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    // Probe whether a shared state file may exist via CreateFileW directly
    // (WITHOUT .NET Framework's File.Exists, which returns false on Win32
    // access/I/O errors). Returns false ONLY on definitive absence
    // (ERROR_FILE_NOT_FOUND = 2 or ERROR_PATH_NOT_FOUND = 3); returns true on
    // existing files AND on ERROR_ACCESS_DENIED (5) or transient I/O errors so
    // callers fail closed instead of treating an unreadable file as absent.
    static bool SharedStateFileMayExist(string file) {
      if (String.IsNullOrEmpty(file)) return false;
      using (SafeFileHandle handle = CreateFileW(
        file,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero)) {
        if (!handle.IsInvalid) return true;
        int err = Marshal.GetLastWin32Error();
        return err != 2 && err != 3;
      }
    }

    // Open a shared state file once with FILE_FLAG_OPEN_REPARSE_POINT and verify
    // regular non-reparse identity + <= MAX_SHARED_STATE_BYTES before returning
    // the pinned SafeFileHandle for both GetSecurityInfo and bounded UTF-8 reads.
    // Throws FileNotFoundException (2) / DirectoryNotFoundException (3) ONLY on
    // genuine absence; ALWAYS throws UnauthorizedAccessException (5) or IOException
    // on access/transient I/O errors so callers never treat unreadable files as absent.
    static SafeFileHandle OpenPinnedSharedStateHandle(string file) {
      SafeFileHandle handle = CreateFileW(
        file,
        GENERIC_READ | READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero);
      if (handle.IsInvalid) {
        int openErr = Marshal.GetLastWin32Error();
        handle.Dispose();
        if (openErr == 2)
          throw new FileNotFoundException("Shared sandbox state file not found: " + file, file);
        if (openErr == 3)
          throw new DirectoryNotFoundException("Shared sandbox state directory not found: " + file);
        if (openErr == 5)
          throw new UnauthorizedAccessException("Access denied opening shared sandbox state file: " + file);
        throw new IOException("Failed to open shared sandbox state file: " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
      }
      try {
        ByHandleFileInformation fileInfo;
        if (!GetFileInformationByHandle(handle, out fileInfo)) {
          int infoErr = Marshal.GetLastWin32Error();
          throw new IOException("Failed to inspect shared sandbox state file handle: " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
        }
        if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
          throw new IOException("Reparse point in shared sandbox state");
        if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
          throw new IOException("Shared sandbox state path is a directory");
        long fileSize = (((long)fileInfo.FileSizeHigh) << 32) | (long)fileInfo.FileSizeLow;
        if (fileSize < 0 || fileSize > MAX_SHARED_STATE_BYTES)
          throw new IOException("Shared sandbox state file exceeds maximum size");
        return handle;
      } catch {
        handle.Dispose();
        throw;
      }
    }

    // Read at most maxBytes UTF-8 bytes from an already-validated pinned
    // FileStream (reading at most maxBytes + 1 bytes and throwing immediately
    // on overflow — ZERO unbounded File.ReadAllText allocations).
    static string ReadBoundedUtf8FromStream(FileStream stream, int maxBytes) {
      using (var ms = new MemoryStream()) {
        byte[] buffer = new byte[4096];
        int total = 0;
        while (true) {
          int remaining = (maxBytes + 1) - total;
          int toRead = remaining < buffer.Length ? remaining : buffer.Length;
          int n = stream.Read(buffer, 0, toRead);
          if (n <= 0) break;
          total += n;
          if (total > maxBytes)
            throw new IOException("Shared sandbox state file exceeds maximum size");
          ms.Write(buffer, 0, n);
        }
        return Encoding.UTF8.GetString(ms.ToArray());
      }
    }

    static void VerifyPreReadSharedStateHandle(SafeFileHandle handle, string file) {
      SecurityIdentifier currentUserSid = CurrentUserSid();
      IntPtr ownerPtr, group, daclPtr, sacl, sd;
      uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        out ownerPtr, out group, out daclPtr, out sacl, out sd);
      if (err != 0)
        throw new IOException("Failed to inspect pinned shared sandbox state file security: " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      try {
        if (ownerPtr == IntPtr.Zero || !IsValidSid(ownerPtr))
          throw new IOException("Shared sandbox state file has invalid owner SID");
        var fileOwner = new SecurityIdentifier(ownerPtr);
        if (IsBroadUntrustedPrincipal(fileOwner))
          throw new IOException("Untrusted broad shared sandbox state file owner: " + fileOwner.Value);
        if (IsPathInUserGrantsDirectory(file)) {
          if (!IsTrustedOwnerOrWriterSid(fileOwner, currentUserSid, null))
            throw new IOException("Untrusted shared sandbox state file owner: " + fileOwner.Value);
        }
        if (daclPtr == IntPtr.Zero)
          throw new IOException("Shared sandbox state file has untrusted NULL DACL");
        uint aceCount = GetAclAceCount(daclPtr);
        for (uint i = 0; i < aceCount; ++i) {
          IntPtr acePtr;
          if (!GetAce(daclPtr, i, out acePtr))
            throw new IOException("Failed to inspect ACE in shared sandbox state file DACL");
          AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
          if (header.AceType == ACCESS_DENIED_ACE_TYPE) continue;
          if (header.AceType != ACCESS_ALLOWED_ACE_TYPE || header.AceSize < 16)
            throw new IOException("Shared sandbox state file contains unsupported or malformed ACE type: " + header.AceType);
          IntPtr aceSid = new IntPtr(acePtr.ToInt64() + 8);
          if (!IsValidSid(aceSid))
            throw new IOException("Shared sandbox state file contains ACE with invalid SID");
          uint rawMask = unchecked((uint)Marshal.ReadInt32(acePtr, 4));
          uint expandedMask = ExpandGenericFileRights(rawMask);
          var acePrincipal = new SecurityIdentifier(aceSid);
          if (acePrincipal.Equals(OwnerRightsSid)) {
            if ((expandedMask & ~AUTHORIZED_USER_STATE_FILE_MASK) != 0 ||
                (expandedMask & STATE_NON_OWNER_FORBIDDEN_MASK) != 0 ||
                (rawMask & 0x10000000u) != 0) {
              throw new IOException("Shared sandbox state file grants disallowed OWNER RIGHTS (S-1-3-4) permissions");
            }
            continue;
          }
          if ((expandedMask & (STATE_WRITE_MODIFY_MASK | STATE_NON_OWNER_FORBIDDEN_MASK)) == 0) continue;
          if (IsBroadUntrustedPrincipal(acePrincipal)) {
            throw new IOException("Shared sandbox state file grants write/modify access to untrusted principal: " + acePrincipal.Value);
          }
        }
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    static void VerifyTrustedSharedStateHandle(SafeFileHandle handle, string file, SecurityIdentifier workspaceOwnerSid, string workspacePath) {
      SecurityIdentifier currentUserSid = CurrentUserSid();
      List<SecurityIdentifier> trustedSids = TrustedStateSids(workspaceOwnerSid);
      bool trustedWorkspaceOwner = IsTrustedWorkspaceOwnerSid(workspaceOwnerSid);
      bool inUserDir = IsPathInUserGrantsDirectory(file);
      IntPtr ownerPtr, group, daclPtr, sacl, sd;
      uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        out ownerPtr, out group, out daclPtr, out sacl, out sd);
      if (err != 0)
        throw new IOException("Failed to inspect pinned shared sandbox state file security: " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      try {
        if (ownerPtr == IntPtr.Zero || !IsValidSid(ownerPtr))
          throw new IOException("Shared sandbox state file has invalid owner SID");
        var fileOwner = new SecurityIdentifier(ownerPtr);
        bool ownerAuthorizedByWorkspace = false;
        if (!IsTrustedOwnerOrWriterSid(fileOwner, currentUserSid, workspaceOwnerSid)) {
          if (String.IsNullOrEmpty(workspacePath) || !WorkspaceAuthorizesUserSid(workspacePath, fileOwner)) {
            throw new IOException("Untrusted shared sandbox state file owner: " + fileOwner.Value);
          }
          ownerAuthorizedByWorkspace = true;
        } else if (!IsTrustedStateSid(fileOwner, trustedSids)) {
          throw new IOException("Untrusted shared sandbox state file owner: " + fileOwner.Value);
        }
        bool fileOwnerIsPrivileged =
          fileOwner.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
          fileOwner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
          (trustedWorkspaceOwner && workspaceOwnerSid != null && fileOwner.Equals(workspaceOwnerSid));
        if (daclPtr == IntPtr.Zero)
          throw new IOException("Shared sandbox state file has untrusted NULL DACL");
        uint aceCount = GetAclAceCount(daclPtr);
        bool hasRestrictiveOwnerRightsAce = false;
        for (uint i = 0; i < aceCount; ++i) {
          IntPtr acePtr;
          if (!GetAce(daclPtr, i, out acePtr))
            throw new IOException("Failed to inspect ACE in shared sandbox state file DACL");
          AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
          if (header.AceType == ACCESS_DENIED_ACE_TYPE) continue;
          if (header.AceType != ACCESS_ALLOWED_ACE_TYPE || header.AceSize < 16)
            throw new IOException("Shared sandbox state file contains unsupported or malformed ACE type: " + header.AceType);
          IntPtr aceSid = new IntPtr(acePtr.ToInt64() + 8);
          if (!IsValidSid(aceSid))
            throw new IOException("Shared sandbox state file contains ACE with invalid SID");
          uint rawMask = unchecked((uint)Marshal.ReadInt32(acePtr, 4));
          uint expandedMask = ExpandGenericFileRights(rawMask);
          var acePrincipal = new SecurityIdentifier(aceSid);
          if (acePrincipal.Equals(OwnerRightsSid)) {
            if ((expandedMask & ~AUTHORIZED_USER_STATE_FILE_MASK) != 0 ||
                (expandedMask & STATE_NON_OWNER_FORBIDDEN_MASK) != 0 ||
                (rawMask & 0x10000000u) != 0) {
              throw new IOException("Shared sandbox state file grants privileged DACL/ownership rights via OWNER RIGHTS (S-1-3-4)");
            }
            if ((header.AceFlags & INHERIT_ONLY_ACE) == 0) {
              hasRestrictiveOwnerRightsAce = true;
            }
            continue;
          }
          if ((expandedMask & (STATE_WRITE_MODIFY_MASK | STATE_NON_OWNER_FORBIDDEN_MASK)) == 0) continue;
          if (IsBroadUntrustedPrincipal(acePrincipal) ||
              !IsTrustedOwnerOrWriterSid(acePrincipal, currentUserSid, workspaceOwnerSid)) {
            bool authorizedCrossAccountWriter =
              !IsBroadUntrustedPrincipal(acePrincipal) &&
              ((ownerAuthorizedByWorkspace && acePrincipal.Equals(fileOwner)) ||
               (!String.IsNullOrEmpty(workspacePath) && WorkspaceAuthorizesUserSid(workspacePath, acePrincipal)));
            if (!authorizedCrossAccountWriter) {
              throw new IOException("Shared sandbox state file grants write/modify access to untrusted principal: " + acePrincipal.Value);
            }
          } else if (!IsTrustedStateSid(acePrincipal, trustedSids)) {
            throw new IOException("Shared sandbox state file grants write/modify access to untrusted principal: " + acePrincipal.Value);
          }
          bool isPrivilegedPrincipal =
            acePrincipal.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
            acePrincipal.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
            (trustedWorkspaceOwner && workspaceOwnerSid != null && acePrincipal.Equals(workspaceOwnerSid));
          if (!inUserDir && workspaceOwnerSid != null && !isPrivilegedPrincipal &&
              (expandedMask & STATE_NON_OWNER_FORBIDDEN_MASK) != 0) {
            throw new IOException("Shared sandbox state file grants privileged DACL/ownership rights to non-owner principal: " + acePrincipal.Value);
          }
        }
        if (!inUserDir && !fileOwnerIsPrivileged && !hasRestrictiveOwnerRightsAce) {
          throw new IOException("Shared sandbox state file owned by non-owner principal lacks restrictive OWNER RIGHTS (S-1-3-4) ACE: " + fileOwner.Value);
        }
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    static bool WorkspaceAuthorizesCandidate(string workspacePath, SafeFileHandle workspaceHandle, SecurityIdentifier candidateSid) {
      if (workspaceHandle != null && !workspaceHandle.IsInvalid) {
        return WorkspaceAuthorizesUserSidOnHandle(workspaceHandle, candidateSid);
      }
      return !String.IsNullOrEmpty(workspacePath) && WorkspaceAuthorizesUserSid(workspacePath, candidateSid);
    }

    static void VerifyTrustedSharedStateDescriptor(IntPtr ownerPtr, IntPtr daclPtr, string file, SecurityIdentifier workspaceOwnerSid, string workspacePath, SafeFileHandle workspaceHandle) {
      SecurityIdentifier currentUserSid = CurrentUserSid();
      List<SecurityIdentifier> trustedSids = TrustedStateSids(workspaceOwnerSid);
      bool trustedWorkspaceOwner = IsTrustedWorkspaceOwnerSid(workspaceOwnerSid);
      bool inUserDir = IsPathInUserGrantsDirectory(file);
      if (ownerPtr == IntPtr.Zero || !IsValidSid(ownerPtr))
        throw new IOException("Shared sandbox state file has invalid owner SID");
      var fileOwner = new SecurityIdentifier(ownerPtr);
      bool ownerAuthorizedByWorkspace = false;
      if (!IsTrustedOwnerOrWriterSid(fileOwner, currentUserSid, workspaceOwnerSid)) {
        if (!WorkspaceAuthorizesCandidate(workspacePath, workspaceHandle, fileOwner)) {
          throw new IOException("Untrusted shared sandbox state file owner: " + fileOwner.Value);
        }
        ownerAuthorizedByWorkspace = true;
      } else if (!IsTrustedStateSid(fileOwner, trustedSids)) {
        throw new IOException("Untrusted shared sandbox state file owner: " + fileOwner.Value);
      }
      bool fileOwnerIsPrivileged =
        fileOwner.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
        fileOwner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
        (trustedWorkspaceOwner && workspaceOwnerSid != null && fileOwner.Equals(workspaceOwnerSid));
      if (daclPtr == IntPtr.Zero)
        throw new IOException("Shared sandbox state file has untrusted NULL DACL");
      uint aceCount = GetAclAceCount(daclPtr);
      bool hasRestrictiveOwnerRightsAce = false;
      for (uint i = 0; i < aceCount; ++i) {
        IntPtr acePtr;
        if (!GetAce(daclPtr, i, out acePtr))
          throw new IOException("Failed to inspect ACE in shared sandbox state file DACL");
        AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
        if (header.AceType == ACCESS_DENIED_ACE_TYPE) continue;
        if (header.AceType != ACCESS_ALLOWED_ACE_TYPE || header.AceSize < 16)
          throw new IOException("Shared sandbox state file contains unsupported or malformed ACE type: " + header.AceType);
        IntPtr aceSid = new IntPtr(acePtr.ToInt64() + 8);
        if (!IsValidSid(aceSid))
          throw new IOException("Shared sandbox state file contains ACE with invalid SID");
        uint rawMask = unchecked((uint)Marshal.ReadInt32(acePtr, 4));
        uint expandedMask = ExpandGenericFileRights(rawMask);
        var acePrincipal = new SecurityIdentifier(aceSid);
        if (acePrincipal.Equals(OwnerRightsSid)) {
          if ((expandedMask & ~AUTHORIZED_USER_STATE_FILE_MASK) != 0 ||
              (expandedMask & STATE_NON_OWNER_FORBIDDEN_MASK) != 0 ||
              (rawMask & 0x10000000u) != 0) {
            throw new IOException("Shared sandbox state file grants privileged DACL/ownership rights via OWNER RIGHTS (S-1-3-4)");
          }
          if ((header.AceFlags & INHERIT_ONLY_ACE) == 0) {
            hasRestrictiveOwnerRightsAce = true;
          }
          continue;
        }
        if ((expandedMask & (STATE_WRITE_MODIFY_MASK | STATE_NON_OWNER_FORBIDDEN_MASK)) == 0) continue;
        if (IsBroadUntrustedPrincipal(acePrincipal) ||
            !IsTrustedOwnerOrWriterSid(acePrincipal, currentUserSid, workspaceOwnerSid)) {
          bool authorizedCrossAccountWriter =
            !IsBroadUntrustedPrincipal(acePrincipal) &&
            ((ownerAuthorizedByWorkspace && acePrincipal.Equals(fileOwner)) ||
             WorkspaceAuthorizesCandidate(workspacePath, workspaceHandle, acePrincipal));
          if (!authorizedCrossAccountWriter) {
            throw new IOException("Shared sandbox state file grants write/modify access to untrusted principal: " + acePrincipal.Value);
          }
        } else if (!IsTrustedStateSid(acePrincipal, trustedSids)) {
          throw new IOException("Shared sandbox state file grants write/modify access to untrusted principal: " + acePrincipal.Value);
        }
        bool isPrivilegedPrincipal =
          acePrincipal.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
          acePrincipal.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
          (trustedWorkspaceOwner && workspaceOwnerSid != null && acePrincipal.Equals(workspaceOwnerSid));
        if (!inUserDir && workspaceOwnerSid != null && !isPrivilegedPrincipal &&
            (expandedMask & STATE_NON_OWNER_FORBIDDEN_MASK) != 0) {
          throw new IOException("Shared sandbox state file grants privileged DACL/ownership rights to non-owner principal: " + acePrincipal.Value);
        }
      }
      if (!inUserDir && !fileOwnerIsPrivileged && !hasRestrictiveOwnerRightsAce) {
        throw new IOException("Shared sandbox state file owned by non-owner principal lacks restrictive OWNER RIGHTS (S-1-3-4) ACE: " + fileOwner.Value);
      }
    }

    static void VerifyTrustedSharedStateFile(string file, SecurityIdentifier workspaceOwnerSid, string workspacePath, SafeFileHandle workspaceHandle) {
      if (workspaceHandle == null || workspaceHandle.IsInvalid) {
        VerifyTrustedSharedStateFile(file, workspaceOwnerSid, workspacePath);
        return;
      }
      if ((File.GetAttributes(file) & FileAttributes.ReparsePoint) != 0)
        throw new IOException("Reparse point in shared sandbox state");
      IntPtr ownerPtr, group, daclPtr, sacl, sd;
      uint err = GetNamedSecurityInfoW(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        out ownerPtr, out group, out daclPtr, out sacl, out sd);
      if (err != 0) {
        if (err == 5)
          throw new UnauthorizedAccessException("Access denied inspecting shared sandbox state file security: " + file);
        throw new IOException("Failed to inspect shared sandbox state file security: " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      }
      try {
        VerifyTrustedSharedStateDescriptor(ownerPtr, daclPtr, file, workspaceOwnerSid, workspacePath, workspaceHandle);
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    static void VerifyTrustedSharedStateHandle(SafeFileHandle handle, string file, SecurityIdentifier workspaceOwnerSid, string workspacePath, SafeFileHandle workspaceHandle) {
      if (workspaceHandle == null || workspaceHandle.IsInvalid) {
        VerifyTrustedSharedStateHandle(handle, file, workspaceOwnerSid, workspacePath);
        return;
      }
      IntPtr ownerPtr, group, daclPtr, sacl, sd;
      uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        out ownerPtr, out group, out daclPtr, out sacl, out sd);
      if (err != 0) {
        if (err == 5)
          throw new UnauthorizedAccessException("Access denied inspecting pinned shared sandbox state handle security: " + file);
        throw new IOException("Failed to inspect pinned shared sandbox state handle security: " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      }
      try {
        VerifyTrustedSharedStateDescriptor(ownerPtr, daclPtr, file, workspaceOwnerSid, workspacePath, workspaceHandle);
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    static bool IsTrustedStateFile(string statePath, string workspacePath) {
      if (String.IsNullOrEmpty(statePath) || !SharedStateFileMayExist(statePath)) return false;
      try {
        SecurityIdentifier workspaceOwner = !String.IsNullOrEmpty(workspacePath)
          ? TryGetPathOwnerSid(workspacePath) : null;
        VerifyTrustedSharedStateFile(statePath, workspaceOwner, workspacePath);
        return true;
      } catch (IOException) {
        return false;
      } catch (UnauthorizedAccessException) {
        return false;
      }
    }

    static string EnsureSharedGrantsDir(string baseDir) {
      if (String.IsNullOrEmpty(baseDir))
        throw new IOException("Canonical machine-wide ProgramData directory is unavailable");
      string unitFlowDir = Path.Combine(baseDir, "UnitFlow");
      string grantsDir = Path.Combine(unitFlowDir, "grants");
      if (Directory.Exists(grantsDir)) {
        EnsureDirNotReparse(unitFlowDir);
        try {
          VerifySharedGrantsDirectorySecurity(grantsDir);
        } catch (IOException) {
          if (!IsCurrentProcessAdminOrSystem() || !TryUpgradeLegacySharedGrantsDirectoryDacl(grantsDir)) {
            throw;
          }
          VerifySharedGrantsDirectorySecurity(grantsDir);
        }
      } else {
        if (!IsCurrentProcessAdminOrSystem()) {
          throw new IOException("Machine-wide shared sandbox grants directory " + grantsDir + " is not admin-provisioned; standard user refuses to create %ProgramData%\\UnitFlow\\grants");
        }
        Directory.CreateDirectory(unitFlowDir);
        EnsureDirNotReparse(unitFlowDir);
        DirectorySecurity ds = BuildStickySharedGrantsDirSecurity();
        SecurityIdentifier ownerSid = GetCurrentProcessAdminOrSystemOwnerSid();
        if (ownerSid != null) ds.SetOwner(ownerSid);
        try {
          Directory.CreateDirectory(grantsDir, ds);
        } catch (UnauthorizedAccessException e) {
          if (!Directory.Exists(grantsDir))
            throw new IOException("Cannot create canonical shared sandbox grants directory " + grantsDir, e);
        }
        VerifySharedGrantsDirectorySecurity(grantsDir);
      }
      string probe = Path.Combine(grantsDir, ".probe-" + Guid.NewGuid().ToString("N"));
      try {
        FileSecurity probeSecurity = BuildWorkspaceBoundStateFileSecurity(WindowsIdentity.GetCurrent().User);
        using (var s = new FileStream(probe, FileMode.CreateNew, FileSystemRights.Write, FileShare.None, 4096, FileOptions.None, probeSecurity)) {}
        File.Delete(probe);
      } catch (Exception e) {
        try { if (File.Exists(probe)) File.Delete(probe); } catch {}
        throw new IOException("Cannot access canonical shared sandbox grants directory " + grantsDir + ": " + e.Message, e);
      }
      return grantsDir;
    }

    // Store per-invocation .acl recovery journals (and per-user holder state
    // when machine-wide %ProgramData%\UnitFlow\grants is not admin-provisioned
    // and cross-account integrity locking is not needed) in ONE verified
    // per-user directory so accounts cannot forge or block each other.
    static string UserGrantsDirectory() {
      string userSid = WindowsIdentity.GetCurrent().User.Value;
      string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
      string dir;
      if (!String.IsNullOrEmpty(localAppData)) {
        string unitFlowDir = Path.Combine(localAppData, "UnitFlow");
        Directory.CreateDirectory(unitFlowDir);
        EnsureDirNotReparse(unitFlowDir);
        string grantsDir = Path.Combine(unitFlowDir, "grants");
        Directory.CreateDirectory(grantsDir);
        EnsureDirNotReparse(grantsDir);
        dir = Path.Combine(grantsDir, userSid);
      } else {
        dir = Path.Combine(Path.GetTempPath(), "UnitFlow-grants-" + userSid);
      }
      if (!Directory.Exists(dir)) {
        Directory.CreateDirectory(dir, BuildUserGrantsDirSecurity());
      }
      EnsureDirNotReparse(dir);
      VerifyUserGrantsDirectorySecurity(dir);
      return dir;
    }

    // J2 producer-specific journal subdirectory (%LOCALAPPDATA%\UnitFlow\grants\<SID>\dsh)
    // isolates DSH's binary .acl / .acl.pending / .protect files from sibling UnitFlow
    // adapters while keeping shared state-*.json and lpac-protect-*.bin in UserGrantsDirectory().
    static string UserJournalDirectory(string userDirectory) {
      if (String.IsNullOrEmpty(userDirectory)) {
        userDirectory = UserGrantsDirectory();
      }
      string dir = Path.Combine(userDirectory, "dsh");
      if (!Directory.Exists(dir)) {
        Directory.CreateDirectory(dir, BuildUserGrantsDirSecurity());
      }
      EnsureDirNotReparse(dir);
      VerifyUserGrantsDirectorySecurity(dir);
      return dir;
    }

    static string TryGetExistingVerifiedUserJournalDir(string userDir) {
      if (String.IsNullOrEmpty(userDir)) return null;
      string dir = Path.Combine(userDir, "dsh");
      if (!Directory.Exists(dir)) return null;
      EnsureDirNotReparse(dir);
      VerifyUserGrantsDirectorySecurity(dir);
      return dir;
    }

    static bool IsBroadAppContainerOrUntrustedSid(SecurityIdentifier sid) {
      if (IsBroadUntrustedPrincipal(sid)) return true;
      string val = sid.Value;
      if (String.IsNullOrEmpty(val)) return true;
      return String.Equals(val, "S-1-15-2-1", StringComparison.OrdinalIgnoreCase) ||
             String.Equals(val, "S-1-15-2-2", StringComparison.OrdinalIgnoreCase);
    }

    static bool IsVerifiedOwnAppContainerOrCapabilitySid(string profileId, SecurityIdentifier sid) {
      if (String.IsNullOrEmpty(profileId) || sid == null) return false;
      if (!profileId.StartsWith("UnitFlow.", StringComparison.Ordinal)) return false;
      if (IsBroadAppContainerOrUntrustedSid(sid)) return false;
      try {
        SecurityIdentifier capSid = WorkspaceCapability(profileId + ".workspace");
        if (capSid != null && sid.Equals(capSid)) return true;
      } catch (Exception) {}
      try {
        IntPtr derivedPtr;
        if (DeriveAppContainerSidFromAppContainerName(profileId, out derivedPtr) == 0 && derivedPtr != IntPtr.Zero) {
          try {
            if (IsValidSid(derivedPtr) && sid.Equals(new SecurityIdentifier(derivedPtr))) return true;
          } finally {
            FreeSid(derivedPtr);
          }
        }
      } catch (Exception) {}
      return false;
    }

    // Collect verified active per-invocation SIDs from THIS user's own
    // protected %LOCALAPPDATA%\UnitFlow\grants\<SID>\dsh\*.acl (and legacy
    // root %LOCALAPPDATA%\UnitFlow\grants\<SID>\*.acl) journals targeting
    // workspacePath so concurrent same-user AppContainer / Restricted-Token
    // launches on a strictly single-user workspace are recognized while broad
    // S-1-15-2-1/S-1-15-2-2, arbitrary foreign AppContainer SIDs, other users,
    // and all groups remain strictly rejected.
    static HashSet<string> CollectOwnActiveInvocationSids(string userDir, string workspacePath) {
      var sids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
      if (String.IsNullOrEmpty(userDir) || String.IsNullOrEmpty(workspacePath) || !Directory.Exists(userDir)) {
        return sids;
      }
      string targetCanonical = CanonicalTargetPath(workspacePath);
      var dirsToScan = new List<string>(2);
      try {
        string dshDir = TryGetExistingVerifiedUserJournalDir(userDir);
        if (!String.IsNullOrEmpty(dshDir)) dirsToScan.Add(dshDir);
      } catch (IOException) {
      } catch (UnauthorizedAccessException) {}
      dirsToScan.Add(userDir);
      for (int dirIdx = 0; dirIdx < dirsToScan.Count; ++dirIdx) {
        string[] journals;
        try { journals = Directory.GetFiles(dirsToScan[dirIdx], "*.acl"); }
        catch (Exception) { continue; }
        for (int i = 0; i < journals.Length; ++i) {
          string journalPath = journals[i];
          try {
            using (SafeFileHandle handle = CreateFileW(
              journalPath,
              GENERIC_READ | FILE_READ_ATTRIBUTES,
              FILE_SHARE_READ,
              IntPtr.Zero,
              OPEN_EXISTING,
              FILE_FLAG_OPEN_REPARSE_POINT,
              IntPtr.Zero)) {
              if (handle.IsInvalid) continue;
              ByHandleFileInformation info;
              if (!GetFileInformationByHandle(handle, out info)) continue;
              if ((info.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0) continue;
              long size = (((long)info.FileSizeHigh) << 32) | (long)info.FileSizeLow;
              if (size <= 0 || size > MAX_SHARED_STATE_BYTES) continue;
              using (var fs = new FileStream(handle, FileAccess.Read, 4096, false))
              using (var reader = new BinaryReader(fs, Encoding.UTF8)) {
                string id = ReadBoundedJournalString(reader, fs);
                string sidValue = ReadBoundedJournalString(reader, fs);
                bool app = ReadStrictBool(reader);
                string journalWorkspace = ReadBoundedJournalString(reader, fs);
                if (String.IsNullOrEmpty(id) || !id.StartsWith("UnitFlow.", StringComparison.Ordinal)) continue;
                bool targetsPath = !String.IsNullOrEmpty(journalWorkspace) &&
                  String.Equals(CanonicalTargetPath(journalWorkspace), targetCanonical, StringComparison.Ordinal);
                if (!targetsPath && fs.Position < fs.Length) {
                  ReadStrictBool(reader); // readOnly
                  int deniedCount = reader.ReadInt32();
                  if (deniedCount >= 0 && deniedCount <= MaxJournalPathListCount) {
                    for (int d = 0; d < deniedCount; ++d) {
                      string dp = ReadBoundedJournalString(reader, fs);
                      if (!targetsPath && !String.IsNullOrEmpty(dp) &&
                          String.Equals(CanonicalTargetPath(dp), targetCanonical, StringComparison.Ordinal)) {
                        targetsPath = true;
                      }
                    }
                    int readSeen = 0;
                    while (!targetsPath && fs.Position < fs.Length && readSeen <= MaxJournalPathListCount) {
                      string entry = ReadBoundedJournalString(reader, fs);
                      if (entry.Length == 0) break;
                      readSeen++;
                      if (String.Equals(CanonicalTargetPath(entry), targetCanonical, StringComparison.Ordinal)) {
                        targetsPath = true;
                      }
                    }
                  }
                }
                if (!targetsPath) continue;
                var sid = new SecurityIdentifier(sidValue);
                if (IsBroadAppContainerOrUntrustedSid(sid)) continue;
                if (app && !IsVerifiedOwnAppContainerOrCapabilitySid(id, sid)) continue;
                sids.Add(sid.Value);
              }
            }
          } catch (Exception) {
            continue;
          }
        }
      }
      return sids;
    }

    // Inspect workspacePath's pinned handle owner and DACL atomically: return
    // true ONLY when workspacePath is a non-reparse object owned by
    // currentUserSid with a non-NULL DACL whose EVERY Allow ACE trustee
    // (ignoring CREATOR OWNER inherit-only) is strictly in
    // { LocalSystemSid, BuiltinAdministratorsSid, currentUserSid } or a
    // verified own active UnitFlow per-invocation SID from this user's own
    // protected .acl journals — ZERO access granted to any other user, group,
    // S-1-15-2-1, S-1-15-2-2, or arbitrary foreign AppContainer SID.
    static bool IsStrictlySingleUserWorkspace(string workspacePath, SecurityIdentifier currentUserSid) {
      if (String.IsNullOrEmpty(workspacePath) || currentUserSid == null) return false;
      HashSet<string> ownInvocationSids = CollectOwnActiveInvocationSids(TryGetVerifiedUserGrantsDir(), workspacePath);
      using (SafeFileHandle handle = CreateFileW(
        workspacePath,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero)) {
        if (handle.IsInvalid) return false;
        ByHandleFileInformation fileInfo;
        if (!GetFileInformationByHandle(handle, out fileInfo)) return false;
        if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return false;
        IntPtr ownerPtr, group, daclPtr, sacl, sd;
        uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
          out ownerPtr, out group, out daclPtr, out sacl, out sd);
        if (err != 0) return false;
        try {
          if (ownerPtr == IntPtr.Zero || !IsValidSid(ownerPtr)) return false;
          var workspaceOwner = new SecurityIdentifier(ownerPtr);
          if (!workspaceOwner.Equals(currentUserSid)) return false;
          if (daclPtr == IntPtr.Zero) return false;
          uint aceCount = GetAclAceCount(daclPtr);
          for (uint i = 0; i < aceCount; ++i) {
            IntPtr acePtr;
            if (!GetAce(daclPtr, i, out acePtr)) return false;
            AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
            if (header.AceType == ACCESS_DENIED_ACE_TYPE) continue;
            if (header.AceType != ACCESS_ALLOWED_ACE_TYPE || header.AceSize < 16) return false;
            IntPtr aceSid = new IntPtr(acePtr.ToInt64() + 8);
            if (!IsValidSid(aceSid)) return false;
            var acePrincipal = new SecurityIdentifier(aceSid);
            if (acePrincipal.IsWellKnown(WellKnownSidType.CreatorOwnerSid) &&
                (header.AceFlags & INHERIT_ONLY_ACE) != 0) {
              continue;
            }
            bool allowedTrustee =
              acePrincipal.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
              acePrincipal.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
              acePrincipal.Equals(currentUserSid);
            if (!allowedTrustee && !IsBroadAppContainerOrUntrustedSid(acePrincipal) &&
                ownInvocationSids.Contains(acePrincipal.Value)) {
              allowedTrustee = true;
            }
            if (!allowedTrustee) return false;
          }
          return true;
        } catch (Exception) {
          return false;
        } finally {
          if (sd != IntPtr.Zero) LocalFree(sd);
        }
      }
    }

    // Multi-user safe grants directory selection:
    // 1. Always prefer verified admin/SYSTEM-owned %ProgramData%\UnitFlow\grants
    //    when available (shared across all users). Standard users NEVER create
    //    %ProgramData%\UnitFlow\grants so user A cannot squat it and break user B.
    // 2. If %ProgramData%\UnitFlow\grants is absent or untrusted (non-admin):
    //    - For a self-owned workspace, first sweep this user's own stale
    //      %LOCALAPPDATA% .acl journals so stranded AppContainer/invocation ACEs
    //      from crashed prior launches are recovered before the DACL check.
    //    - Allow per-user UserGrantsDirectory() ONLY when
    //      IsStrictlySingleUserWorkspace(workspacePath, currentUserSid) is true
    //      (owned by currentUserSid AND non-NULL DACL granting access ONLY to
    //      {SYSTEM, Administrators, currentUserSid} or verified own active
    //      UnitFlow invocation SIDs), working cleanly for Standard User A on A's
    //      private workspace and Standard User B on B's private workspace.
    //    - For ANY shared multi-user or cross-account workspace (even when
    //      launched by Owner A!), fail closed requiring admin-provisioned
    //      %ProgramData%\UnitFlow\grants so a shared workspace can NEVER split
    //      live holders across private %LOCALAPPDATA% directories!
    static string SharedGrantsDirectory(string workspacePath, bool needsIntegrityLabelLock) {
      string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
      Exception sharedFailure = null;
      try {
        return EnsureSharedGrantsDir(programData);
      } catch (IOException ex) {
        sharedFailure = ex;
      } catch (UnauthorizedAccessException ex) {
        sharedFailure = ex;
      }
      SecurityIdentifier currentUserSid = CurrentUserSid();
      SecurityIdentifier workspaceOwner = GetOwnerSid(workspacePath);
      if (workspaceOwner != null && currentUserSid != null && workspaceOwner.Equals(currentUserSid)) {
        string userDir = TryGetVerifiedUserGrantsDir();
        if (!String.IsNullOrEmpty(userDir)) {
          try {
            Serialized("", delegate {
              string dshJournalDir = TryGetExistingVerifiedUserJournalDir(userDir);
              if (!String.IsNullOrEmpty(dshJournalDir)) {
                SweepStaleJournals(dshJournalDir, userDir, false);
              }
              SweepStaleJournals(userDir, userDir, true);
            });
          } catch (IOException) {
          } catch (UnauthorizedAccessException) {}
        }
      }
      if (workspaceOwner != null && currentUserSid != null && workspaceOwner.Equals(currentUserSid) &&
          IsStrictlySingleUserWorkspace(workspacePath, currentUserSid)) {
        return UserGrantsDirectory();
      }
      bool isSelfOwnedShared = workspaceOwner != null && currentUserSid != null && workspaceOwner.Equals(currentUserSid);
      string prefix = isSelfOwnedShared
        ? "Shared multi-user workspace requires an administrator-provisioned machine-wide grants directory (%ProgramData%\\UnitFlow\\grants owned by SYSTEM or Administrators): "
        : (needsIntegrityLabelLock
          ? "Cross-account writable Restricted-Token workspace requires an administrator-provisioned machine-wide grants directory (%ProgramData%\\UnitFlow\\grants owned by SYSTEM or Administrators): "
          : "Cross-account sandbox workspace requires an administrator-provisioned machine-wide grants directory (%ProgramData%\\UnitFlow\\grants owned by SYSTEM or Administrators): ");
      throw new IOException(
        prefix + (sharedFailure != null ? sharedFailure.Message : "unavailable"),
        sharedFailure);
    }

    static string Sha256Hex(string value) {
      using (var sha = SHA256.Create()) {
        byte[] bytes = sha.ComputeHash(Encoding.UTF8.GetBytes(value));
        var sb = new StringBuilder(bytes.Length * 2);
        for (int i = 0; i < bytes.Length; ++i) sb.Append(bytes[i].ToString("x2"));
        return sb.ToString();
      }
    }

    const int CURRENT_IDENTITY_VERSION = 2;

    sealed class PathHolder {
      public int Pid;
      public long StartTimeUtc;
      public string Id;
      public string PrincipalSid;
      public int IdentityVersion;
    }

    sealed class SharedPathState {
      public string CanonicalPath;
      public string FileId;
      public string OriginalLabelSddl;
      public bool AppliedLowLabel;
      public bool WasNullDacl;
      public List<PathHolder> Holders = new List<PathHolder>();
    }

    static bool IsHolderAlive(PathHolder holder) {
      if (holder == null || holder.Pid <= 0) return false;
      using (var self = Process.GetCurrentProcess()) {
        if (holder.Pid == self.Id) return holder.StartTimeUtc == self.StartTime.ToUniversalTime().Ticks;
      }
      try {
        using (var proc = Process.GetProcessById(holder.Pid)) {
          if (proc.HasExited) return false;
          return proc.StartTime.ToUniversalTime().Ticks == holder.StartTimeUtc;
        }
      } catch (ArgumentException) {
        return false;
      } catch (InvalidOperationException) {
        return false;
      } catch (Win32Exception e) {
        // Process.GetProcessById found the PID in the active process table,
        // and ERROR_ACCESS_DENIED (5) indicates a live process owned by another
        // Windows account. Preserve its holder entry instead of prematurely
        // restoring Medium integrity while that account is still running.
        if (e.NativeErrorCode == 5) return true;
        return false;
      }
    }

    static string JsonEscape(string value) {
      if (value == null) return "null";
      var sb = new StringBuilder(value.Length + 2);
      sb.Append('"');
      for (int i = 0; i < value.Length; ++i) {
        char c = value[i];
        if (c == '"') sb.Append("\\\"");
        else if (c == '\\') sb.Append("\\\\");
        else if (c == '\b') sb.Append("\\b");
        else if (c == '\f') sb.Append("\\f");
        else if (c == '\n') sb.Append("\\n");
        else if (c == '\r') sb.Append("\\r");
        else if (c == '\t') sb.Append("\\t");
        else if (c < 0x20) sb.Append("\\u" + ((int)c).ToString("x4"));
        else sb.Append(c);
      }
      sb.Append('"');
      return sb.ToString();
    }

    static string SerializeSharedState(SharedPathState state, bool legacyCompat = false) {
      var sb = new StringBuilder();
      sb.Append("{");
      sb.Append("\"canonicalPath\":").Append(JsonEscape(state.CanonicalPath != null ? state.CanonicalPath : "")).Append(",");
      if (!String.IsNullOrEmpty(state.FileId)) {
        sb.Append("\"fileId\":").Append(JsonEscape(state.FileId)).Append(",");
      }
      sb.Append("\"originalLabelSddl\":").Append(JsonEscape(state.OriginalLabelSddl != null ? state.OriginalLabelSddl : "")).Append(",");
      sb.Append("\"appliedLowLabel\":").Append(state.AppliedLowLabel ? "true" : "false").Append(",");
      sb.Append("\"wasNullDacl\":").Append(state.WasNullDacl ? "true" : "false").Append(",");
      sb.Append("\"holders\":[");
      for (int i = 0; i < state.Holders.Count; ++i) {
        if (i > 0) sb.Append(",");
        var h = state.Holders[i];
        sb.Append("{\"pid\":").Append(h.Pid.ToString(CultureInfo.InvariantCulture));
        sb.Append(",\"startTimeUtc\":").Append(h.StartTimeUtc.ToString(CultureInfo.InvariantCulture));
        sb.Append(",\"id\":").Append(JsonEscape(h.Id != null ? h.Id : ""));
        if (!legacyCompat) {
          if (!String.IsNullOrEmpty(h.PrincipalSid)) {
            sb.Append(",\"principalSid\":").Append(JsonEscape(h.PrincipalSid));
          }
          if (h.IdentityVersion > 0) {
            sb.Append(",\"identityVersion\":").Append(h.IdentityVersion.ToString(CultureInfo.InvariantCulture));
          }
        }
        sb.Append("}");
      }
      sb.Append("]}");
      return sb.ToString();
    }

    // Companion per-state-file explicit-SID sidecar (state-<fid64>.sids.json)
    // preserving currently-live holders' explicit S-1-5-21-* / S-1-12-1-*
    // restricted-token SIDs that differ from TryDeriveRestrictedTokenSid(id)
    // across NTFS consolidation while keeping canonical state-<fid64>.json
    // strictly 3-field legacy JSON (pid, startTimeUtc, id) (OC R14 #9).
    const int SHARED_STATE_SID_HINTS_SCHEMA_VERSION = 1;

    sealed class SharedStateSidHintEntry {
      public int Pid;
      public long StartTimeUtc;
      public string Id;
      public string Sid;
    }

    sealed class SharedStateSidHints {
      public int SchemaVersion;
      public string PathHash;
      public string FileId;
      public List<SharedStateSidHintEntry> Holders = new List<SharedStateSidHintEntry>();
    }

    static bool IsHex64(string value) {
      if (String.IsNullOrEmpty(value) || value.Length != 64) return false;
      for (int i = 0; i < value.Length; ++i) {
        char c = value[i];
        bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!ok) return false;
      }
      return true;
    }

    static string GetSharedStateSidHintsPath(string stateFile) {
      if (String.IsNullOrEmpty(stateFile)) return null;
      string dir = Path.GetDirectoryName(stateFile);
      string fileName = Path.GetFileName(stateFile);
      if (String.IsNullOrEmpty(fileName)) return null;
      if (!fileName.StartsWith("state-", StringComparison.Ordinal) ||
          !fileName.EndsWith(".json", StringComparison.Ordinal) ||
          fileName.EndsWith(".sids.json", StringComparison.Ordinal)) {
        return null;
      }
      string stem = fileName.Substring(0, fileName.Length - ".json".Length);
      string hintsName = stem + ".sids.json";
      return String.IsNullOrEmpty(dir) ? hintsName : Path.Combine(dir, hintsName);
    }

    static string ExtractStateHashFromFileName(string stateFile) {
      if (String.IsNullOrEmpty(stateFile)) return null;
      string fileName = Path.GetFileName(stateFile);
      if (String.IsNullOrEmpty(fileName)) return null;
      if (!fileName.StartsWith("state-", StringComparison.Ordinal) ||
          !fileName.EndsWith(".json", StringComparison.Ordinal) ||
          fileName.EndsWith(".sids.json", StringComparison.Ordinal)) {
        return null;
      }
      string hash = fileName.Substring("state-".Length, fileName.Length - "state-".Length - ".json".Length);
      if (!IsHex64(hash)) return null;
      return hash.ToLowerInvariant();
    }

    static string TryGetNonDerivedExplicitPrincipalSid(PathHolder holder) {
      if (holder == null || String.IsNullOrEmpty(holder.PrincipalSid)) return null;
      if (!IsHolderAlive(holder)) return null;
      SecurityIdentifier explicitSid;
      try {
        explicitSid = new SecurityIdentifier(holder.PrincipalSid);
      } catch (ArgumentException) {
        return null;
      }
      if (!IsDomainOrAccountSid(explicitSid) || IsBroadAppContainerOrUntrustedSid(explicitSid)) return null;
      if (!String.IsNullOrEmpty(holder.Id) && holder.Id.StartsWith("UnitFlow.", StringComparison.Ordinal)) {
        SecurityIdentifier derivedSid = TryDeriveRestrictedTokenSid(holder.Id);
        if (derivedSid != null && derivedSid.Equals(explicitSid)) {
          return null;
        }
      }
      return explicitSid.Value;
    }

    static SharedStateSidHints BuildSharedStateSidHints(string stateFile, SharedPathState state) {
      if (state == null || state.Holders == null || state.Holders.Count == 0) return null;
      string pathHash = ExtractStateHashFromFileName(stateFile);
      if (String.IsNullOrEmpty(pathHash)) return null;
      var hints = new SharedStateSidHints {
        SchemaVersion = SHARED_STATE_SID_HINTS_SCHEMA_VERSION,
        PathHash = pathHash,
        FileId = state.FileId != null ? state.FileId : "",
      };
      var seenKeys = new Dictionary<string, bool>(StringComparer.Ordinal);
      for (int i = 0; i < state.Holders.Count; ++i) {
        PathHolder h = state.Holders[i];
        string explicitSid = TryGetNonDerivedExplicitPrincipalSid(h);
        if (String.IsNullOrEmpty(explicitSid)) continue;
        string holderId = h.Id != null ? h.Id : "";
        string key = h.Pid.ToString(CultureInfo.InvariantCulture) + ":" +
          h.StartTimeUtc.ToString(CultureInfo.InvariantCulture) + ":" + holderId;
        if (seenKeys.ContainsKey(key)) continue;
        seenKeys[key] = true;
        hints.Holders.Add(new SharedStateSidHintEntry {
          Pid = h.Pid,
          StartTimeUtc = h.StartTimeUtc,
          Id = holderId,
          Sid = explicitSid,
        });
      }
      return hints;
    }

    static string SerializeSharedStateSidHints(SharedStateSidHints hints) {
      var sb = new StringBuilder();
      sb.Append("{");
      sb.Append("\"schemaVersion\":").Append(hints.SchemaVersion.ToString(CultureInfo.InvariantCulture)).Append(",");
      sb.Append("\"pathHash\":").Append(JsonEscape(hints.PathHash != null ? hints.PathHash : "")).Append(",");
      sb.Append("\"fileId\":").Append(JsonEscape(hints.FileId != null ? hints.FileId : "")).Append(",");
      sb.Append("\"holders\":[");
      for (int i = 0; i < hints.Holders.Count; ++i) {
        if (i > 0) sb.Append(",");
        SharedStateSidHintEntry h = hints.Holders[i];
        sb.Append("{\"pid\":").Append(h.Pid.ToString(CultureInfo.InvariantCulture));
        sb.Append(",\"startTimeUtc\":").Append(h.StartTimeUtc.ToString(CultureInfo.InvariantCulture));
        sb.Append(",\"id\":").Append(JsonEscape(h.Id != null ? h.Id : ""));
        sb.Append(",\"sid\":").Append(JsonEscape(h.Sid != null ? h.Sid : ""));
        sb.Append("}");
      }
      sb.Append("]}");
      return sb.ToString();
    }

    static bool IsUntrustedSharedStateIoException(IOException e) {
      if (e == null || e.InnerException != null) return false;
      string msg = e.Message;
      if (String.IsNullOrEmpty(msg)) return false;
      return msg.StartsWith("Reparse point in shared sandbox state", StringComparison.Ordinal) ||
             msg.StartsWith("Shared sandbox state path is a directory", StringComparison.Ordinal) ||
             msg.StartsWith("Shared sandbox state file exceeds maximum size", StringComparison.Ordinal) ||
             msg.StartsWith("Untrusted shared sandbox state file owner:", StringComparison.Ordinal) ||
             msg.StartsWith("Shared sandbox state file has invalid owner SID", StringComparison.Ordinal) ||
             msg.StartsWith("Shared sandbox state file has untrusted NULL DACL", StringComparison.Ordinal) ||
             msg.StartsWith("Shared sandbox state file contains ", StringComparison.Ordinal) ||
             msg.StartsWith("Shared sandbox state file grants ", StringComparison.Ordinal) ||
             msg.StartsWith("Shared sandbox state file owned by non-owner principal lacks restrictive OWNER RIGHTS", StringComparison.Ordinal);
    }

    sealed class SimpleJsonParser {
      const char OpenBrace = (char)0x7b;
      const char CloseBrace = (char)0x7d;
      const char OpenBracket = (char)0x5b;
      const char CloseBracket = (char)0x5d;
      readonly string text;
      int pos;
      public SimpleJsonParser(string text) { this.text = text; this.pos = 0; }
      void SkipWs() {
        while (pos < text.Length && (text[pos] == ' ' || text[pos] == '\t' || text[pos] == '\r' || text[pos] == '\n')) pos++;
      }
      void Expect(char expected) {
        SkipWs();
        if (pos >= text.Length || text[pos] != expected) throw new IOException("Invalid shared state JSON");
        pos++;
      }
      public void ExpectEnd() {
        SkipWs();
        if (pos != text.Length) throw new IOException("Trailing data after JSON document");
      }
      public string ReadString() {
        SkipWs();
        if (pos >= text.Length || text[pos] != '"') throw new IOException("Expected JSON string");
        pos++;
        var sb = new StringBuilder();
        while (pos < text.Length) {
          char c = text[pos++];
          if (c == '"') return sb.ToString();
          if (c == '\\') {
            if (pos >= text.Length) throw new IOException("Truncated JSON escape");
            char esc = text[pos++];
            if (esc == '"' || esc == '\\' || esc == '/') sb.Append(esc);
            else if (esc == 'b') sb.Append('\b');
            else if (esc == 'f') sb.Append('\f');
            else if (esc == 'n') sb.Append('\n');
            else if (esc == 'r') sb.Append('\r');
            else if (esc == 't') sb.Append('\t');
            else if (esc == 'u') {
              if (pos + 4 > text.Length) throw new IOException("Truncated unicode escape");
              sb.Append((char)Convert.ToInt32(text.Substring(pos, 4), 16));
              pos += 4;
            } else throw new IOException("Unsupported JSON escape");
          } else sb.Append(c);
        }
        throw new IOException("Unterminated JSON string");
      }
      public bool ReadBool() {
        SkipWs();
        if (pos + 4 <= text.Length && text.Substring(pos, 4) == "true") { pos += 4; return true; }
        if (pos + 5 <= text.Length && text.Substring(pos, 5) == "false") { pos += 5; return false; }
        throw new IOException("Expected JSON boolean");
      }
      public long ReadInt64() {
        SkipWs();
        int start = pos;
        if (pos < text.Length && text[pos] == '-') pos++;
        while (pos < text.Length && text[pos] >= '0' && text[pos] <= '9') pos++;
        if (pos == start) throw new IOException("Expected JSON integer");
        return Int64.Parse(text.Substring(start, pos - start), CultureInfo.InvariantCulture);
      }
      PathHolder ReadHolder() {
        var holder = new PathHolder();
        Expect(OpenBrace);
        SkipWs();
        if (pos < text.Length && text[pos] == CloseBrace) { pos++; return holder; }
        while (true) {
          string key = ReadString();
          Expect(':');
          if (key == "pid") holder.Pid = (int)ReadInt64();
          else if (key == "startTimeUtc") holder.StartTimeUtc = ReadInt64();
          else if (key == "id") holder.Id = ReadString();
          else if (key == "principalSid") holder.PrincipalSid = ReadString();
          else if (key == "identityVersion") holder.IdentityVersion = (int)ReadInt64();
          else throw new IOException("Unknown holder field: " + key);
          SkipWs();
          if (pos < text.Length && text[pos] == ',') { pos++; continue; }
          Expect(CloseBrace);
          return holder;
        }
      }
      public SharedPathState ReadState() {
        var state = new SharedPathState();
        Expect(OpenBrace);
        SkipWs();
        if (pos < text.Length && text[pos] == CloseBrace) { pos++; return state; }
        while (true) {
          string key = ReadString();
          Expect(':');
          if (key == "canonicalPath") state.CanonicalPath = ReadString();
          else if (key == "fileId") state.FileId = ReadString();
          else if (key == "originalDaclSddl") ReadString(); // Ignore legacy field; DACL is never overwritten on release.
          else if (key == "originalLabelSddl") state.OriginalLabelSddl = ReadString();
          else if (key == "appliedLowLabel") state.AppliedLowLabel = ReadBool();
          else if (key == "wasNullDacl") state.WasNullDacl = ReadBool();
          else if (key == "holders") {
            Expect(OpenBracket);
            SkipWs();
            if (pos < text.Length && text[pos] == CloseBracket) { pos++; }
            else {
              while (true) {
                state.Holders.Add(ReadHolder());
                SkipWs();
                if (pos < text.Length && text[pos] == ',') { pos++; continue; }
                Expect(CloseBracket);
                break;
              }
            }
          } else throw new IOException("Unknown shared state field: " + key);
          SkipWs();
          if (pos < text.Length && text[pos] == ',') { pos++; continue; }
          Expect(CloseBrace);
          return state;
        }
      }
      SharedStateSidHintEntry ReadSidHintEntry() {
        var entry = new SharedStateSidHintEntry();
        Expect(OpenBrace);
        SkipWs();
        if (pos < text.Length && text[pos] == CloseBrace) { pos++; return entry; }
        var seen = new Dictionary<string, bool>(StringComparer.Ordinal);
        while (true) {
          string key = ReadString();
          if (seen.ContainsKey(key)) throw new IOException("Duplicate SID hint holder field: " + key);
          seen[key] = true;
          Expect(':');
          if (key == "pid") entry.Pid = (int)ReadInt64();
          else if (key == "startTimeUtc") entry.StartTimeUtc = ReadInt64();
          else if (key == "id") entry.Id = ReadString();
          else if (key == "sid") entry.Sid = ReadString();
          else throw new IOException("Unknown SID hint holder field: " + key);
          SkipWs();
          if (pos < text.Length && text[pos] == ',') { pos++; continue; }
          Expect(CloseBrace);
          return entry;
        }
      }
      public SharedStateSidHints ReadSidHints() {
        var hints = new SharedStateSidHints();
        Expect(OpenBrace);
        SkipWs();
        if (pos < text.Length && text[pos] == CloseBrace) { pos++; ExpectEnd(); return hints; }
        var seen = new Dictionary<string, bool>(StringComparer.Ordinal);
        while (true) {
          string key = ReadString();
          if (seen.ContainsKey(key)) throw new IOException("Duplicate SID hints field: " + key);
          seen[key] = true;
          Expect(':');
          if (key == "schemaVersion") hints.SchemaVersion = (int)ReadInt64();
          else if (key == "pathHash") hints.PathHash = ReadString();
          else if (key == "fileId") hints.FileId = ReadString();
          else if (key == "holders") {
            Expect(OpenBracket);
            SkipWs();
            if (pos < text.Length && text[pos] == CloseBracket) { pos++; }
            else {
              while (true) {
                hints.Holders.Add(ReadSidHintEntry());
                SkipWs();
                if (pos < text.Length && text[pos] == ',') { pos++; continue; }
                Expect(CloseBracket);
                break;
              }
            }
          } else throw new IOException("Unknown SID hints field: " + key);
          SkipWs();
          if (pos < text.Length && text[pos] == ',') { pos++; continue; }
          Expect(CloseBrace);
          ExpectEnd();
          return hints;
        }
      }
      void SkipNumber() {
        SkipWs();
        int start = pos;
        if (pos < text.Length && text[pos] == '-') pos++;
        if (pos >= text.Length || text[pos] < '0' || text[pos] > '9')
          throw new IOException("Invalid JSON number");
        if (text[pos] == '0') {
          pos++;
        } else {
          while (pos < text.Length && text[pos] >= '0' && text[pos] <= '9') pos++;
        }
        if (pos < text.Length && text[pos] == '.') {
          pos++;
          int fracStart = pos;
          while (pos < text.Length && text[pos] >= '0' && text[pos] <= '9') pos++;
          if (pos == fracStart) throw new IOException("Invalid JSON fraction");
        }
        if (pos < text.Length && (text[pos] == 'e' || text[pos] == 'E')) {
          pos++;
          if (pos < text.Length && (text[pos] == '+' || text[pos] == '-')) pos++;
          int expStart = pos;
          while (pos < text.Length && text[pos] >= '0' && text[pos] <= '9') pos++;
          if (pos == expStart) throw new IOException("Invalid JSON exponent");
        }
        if (pos == start) throw new IOException("Invalid JSON number");
      }
      void SkipValue(int depth) {
        if (depth > 64) throw new IOException("JSON nesting too deep");
        SkipWs();
        if (pos >= text.Length) throw new IOException("Unexpected end of JSON");
        char c = text[pos];
        if (c == '"') { ReadString(); return; }
        if (c == 't' || c == 'f') { ReadBool(); return; }
        if (c == 'n') {
          if (pos + 4 <= text.Length && text.Substring(pos, 4) == "null") { pos += 4; return; }
          throw new IOException("Invalid JSON null literal");
        }
        if (c == '-' || (c >= '0' && c <= '9')) { SkipNumber(); return; }
        if (c == OpenBracket) {
          pos++;
          SkipWs();
          if (pos < text.Length && text[pos] == CloseBracket) { pos++; return; }
          while (true) {
            SkipValue(depth + 1);
            SkipWs();
            if (pos < text.Length && text[pos] == ',') { pos++; continue; }
            Expect(CloseBracket);
            return;
          }
        }
        if (c == OpenBrace) {
          pos++;
          SkipWs();
          if (pos < text.Length && text[pos] == CloseBrace) { pos++; return; }
          while (true) {
            ReadString();
            Expect(':');
            SkipValue(depth + 1);
            SkipWs();
            if (pos < text.Length && text[pos] == ',') { pos++; continue; }
            Expect(CloseBrace);
            return;
          }
        }
        throw new IOException("Unexpected JSON token");
      }
      public string ReadStagedJsonPayloadBase64() {
        Expect(OpenBrace);
        SkipWs();
        if (pos < text.Length && text[pos] == CloseBrace)
          throw new IOException("Empty staged JSON payload");
        bool hasMarker = false, hasPolicy = false, hasProgram = false, hasCommandLine = false, hasCwd = false;
        string base64Payload = null;
        while (true) {
          string key = ReadString();
          Expect(':');
          SkipWs();
          if (key == "__unitflowStagedPayload") {
            string marker = ReadString();
            if (marker != "v1") throw new IOException("Invalid staged JSON payload marker");
            hasMarker = true;
          } else if (key == "policy") {
            if (pos >= text.Length || text[pos] != OpenBrace)
              throw new IOException("Staged JSON payload policy must be an object");
            SkipValue(1);
            hasPolicy = true;
          } else if (key == "program") {
            if (String.IsNullOrEmpty(ReadString())) throw new IOException("Empty staged JSON program");
            hasProgram = true;
          } else if (key == "commandLine") {
            ReadString();
            hasCommandLine = true;
          } else if (key == "cwd") {
            if (String.IsNullOrEmpty(ReadString())) throw new IOException("Empty staged JSON cwd");
            hasCwd = true;
          } else if (key == "b") {
            if (base64Payload != null) throw new IOException("Duplicate staged JSON payload field");
            base64Payload = ReadString();
          } else {
            SkipValue(1);
          }
          SkipWs();
          if (pos < text.Length && text[pos] == ',') { pos++; continue; }
          Expect(CloseBrace);
          break;
        }
        SkipWs();
        if (pos != text.Length) throw new IOException("Trailing bytes in staged JSON payload");
        if (!hasMarker || !hasPolicy || !hasProgram || !hasCommandLine || !hasCwd || String.IsNullOrEmpty(base64Payload))
          throw new IOException("Incomplete staged JSON payload");
        return base64Payload;
      }
    }

    static bool TryProbeDirPresence(string dir, out int win32Error) {
      win32Error = 0;
      if (String.IsNullOrEmpty(dir)) {
        win32Error = 3;
        return false;
      }
      using (SafeFileHandle h = CreateFileW(
        dir,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero)) {
        if (h.IsInvalid) {
          win32Error = Marshal.GetLastWin32Error();
          return false;
        }
        return true;
      }
    }

    static bool IsPeerDirUnreadable(string dir) {
      if (String.IsNullOrEmpty(dir)) return false;
      int probeErr;
      if (!TryProbeDirPresence(dir, out probeErr)) {
        return !IsDefinitiveMissingPathError(probeErr);
      }
      IntPtr ownerPtr, group, daclPtr, sacl, sd;
      uint secErr = GetNamedSecurityInfoW(dir, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        out ownerPtr, out group, out daclPtr, out sacl, out sd);
      if (sd != IntPtr.Zero) LocalFree(sd);
      if (secErr != 0 && !IsDefinitiveMissingPathError((int)secErr)) {
        return true;
      }
      return false;
    }

    static string GetRawAdminSharedGrantsDirPath() {
      string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
      if (String.IsNullOrEmpty(programData)) return null;
      return Path.Combine(Path.Combine(programData, "UnitFlow"), "grants");
    }

    static string GetRawUserGrantsDirPath() {
      string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
      if (String.IsNullOrEmpty(localAppData)) return null;
      return Path.Combine(Path.Combine(Path.Combine(localAppData, "UnitFlow"), "grants"), CurrentUserSid().Value);
    }

    static string TryGetVerifiedAdminSharedGrantsDir() {
      string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
      if (String.IsNullOrEmpty(programData)) return null;
      string unitFlowDir = Path.Combine(programData, "UnitFlow");
      string grantsDir = Path.Combine(unitFlowDir, "grants");
      int probeErr;
      if (!TryProbeDirPresence(grantsDir, out probeErr) && IsDefinitiveMissingPathError(probeErr)) {
        return null;
      }
      try {
        EnsureDirNotReparse(unitFlowDir);
        VerifySharedGrantsDirectorySecurity(grantsDir);
        return grantsDir;
      } catch (IOException) {
        return null;
      } catch (UnauthorizedAccessException) {
        return null;
      }
    }

    static string TryGetVerifiedUserGrantsDir() {
      try {
        return UserGrantsDirectory();
      } catch (IOException) {
        return null;
      } catch (UnauthorizedAccessException) {
        return null;
      }
    }

    static bool IsPathInUserGrantsDirectory(string file) {
      if (String.IsNullOrEmpty(file)) return false;
      string parent = Path.GetDirectoryName(file);
      if (String.IsNullOrEmpty(parent)) return false;
      string userDir = TryGetVerifiedUserGrantsDir();
      if (String.IsNullOrEmpty(userDir)) return false;
      return String.Equals(CanonicalTargetPath(parent), CanonicalTargetPath(userDir), StringComparison.Ordinal);
    }

    // Collect all candidate state directories WITHOUT Directory.Exists pre-filtering
    // (which returns false on Win32 ERROR_ACCESS_DENIED = 5). Any unreadable peer
    // directory is kept in the candidate list so direct pinned CreateFileW calls
    // fail closed (UnauthorizedAccessException / IOException / hasUnreadableSibling)
    // rather than silently dropping peer holders.
    static List<string> CollectStateDirectories(string primaryDirectory) {
      var dirs = new List<string>();
      var seen = new HashSet<string>(StringComparer.Ordinal);
      Action<string> addDir = delegate(string candidate) {
        if (String.IsNullOrEmpty(candidate)) return;
        string canonicalDir = CanonicalTargetPath(candidate);
        if (seen.Add(canonicalDir)) dirs.Add(candidate);
      };
      addDir(primaryDirectory);
      addDir(TryGetVerifiedAdminSharedGrantsDir());
      addDir(TryGetVerifiedUserGrantsDir());
      string rawAdmin = GetRawAdminSharedGrantsDirPath();
      if (!String.IsNullOrEmpty(rawAdmin) && IsPeerDirUnreadable(rawAdmin)) {
        addDir(rawAdmin);
      }
      string rawUser = GetRawUserGrantsDirPath();
      if (!String.IsNullOrEmpty(rawUser) && IsPeerDirUnreadable(rawUser)) {
        addDir(rawUser);
      }
      return dirs;
    }

    // Strictly match ONLY the exact Mandatory Integrity Label ACE written by
    // SetLowIntegrityLabel (CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE,
    // SYSTEM_MANDATORY_LABEL_NO_WRITE_UP, S-1-16-4096 / LW, non-inherited):
    // - Exactly one ACE inside S:...(...)
    // - ace_type == "ML"
    // - ace_flags contains BOTH "OI" and "CI" ("OICI" / "CIOI" — NEVER empty "",
    //   NEVER single "OI"/"CI", NEVER inherited "ID", NEVER "IO"/"NP")
    // - rights == "NW" or hex 0x1 / 0X1 (STRICTLY NO_WRITE_UP only)
    // - object_guid == "" and inherit_object_guid == ""
    // - trustee == "LW" or "S-1-16-4096"
    static bool IsLauncherAppliedLowIntegrityLabelSddl(string sddl) {
      if (String.IsNullOrEmpty(sddl)) return false;
      string trimmed = sddl.Trim();
      if (!trimmed.StartsWith("S:", StringComparison.OrdinalIgnoreCase)) return false;
      const char openParen = (char)0x28;
      const char closeParen = (char)0x29;
      int openIdx = trimmed.IndexOf(openParen);
      if (openIdx < 2) return false;
      int closeIdx = trimmed.IndexOf(closeParen, openIdx + 1);
      if (closeIdx <= openIdx || closeIdx != trimmed.Length - 1) return false;
      if (trimmed.IndexOf(openParen, openIdx + 1) >= 0) return false;
      string aceBody = trimmed.Substring(openIdx + 1, closeIdx - openIdx - 1);
      string[] parts = aceBody.Split(';');
      if (parts.Length != 6) return false;
      if (!String.Equals(parts[0], "ML", StringComparison.OrdinalIgnoreCase)) return false;
      string flags = parts[1];
      if (String.IsNullOrEmpty(flags) || (flags.Length % 2) != 0) return false;
      bool hasOi = false;
      bool hasCi = false;
      for (int i = 0; i < flags.Length; i += 2) {
        string token = flags.Substring(i, 2);
        if (String.Equals(token, "OI", StringComparison.OrdinalIgnoreCase)) {
          if (hasOi) return false;
          hasOi = true;
        } else if (String.Equals(token, "CI", StringComparison.OrdinalIgnoreCase)) {
          if (hasCi) return false;
          hasCi = true;
        } else {
          return false;
        }
      }
      if (!hasOi || !hasCi) return false;
      string rights = parts[2];
      bool isNwRight = String.Equals(rights, "NW", StringComparison.OrdinalIgnoreCase);
      if (!isNwRight && rights.StartsWith("0x", StringComparison.OrdinalIgnoreCase) && rights.Length > 2) {
        uint rightMask;
        if (uint.TryParse(rights.Substring(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out rightMask) &&
            rightMask == SYSTEM_MANDATORY_LABEL_NO_WRITE_UP) {
          isNwRight = true;
        }
      }
      if (!isNwRight) return false;
      if (parts[3].Length != 0 || parts[4].Length != 0) return false;
      string trustee = parts[5];
      return String.Equals(trustee, "LW", StringComparison.OrdinalIgnoreCase) ||
             String.Equals(trustee, "S-1-16-4096", StringComparison.OrdinalIgnoreCase);
    }

    static List<PathHolder> MergeHolders(List<PathHolder> primary, List<PathHolder> secondary) {
      var merged = new List<PathHolder>();
      var indexByKey = new Dictionary<string, int>(StringComparer.Ordinal);
      Action<List<PathHolder>> addAll = delegate(List<PathHolder> list) {
        if (list == null) return;
        for (int i = 0; i < list.Count; ++i) {
          PathHolder h = list[i];
          string key = !String.IsNullOrEmpty(h.Id)
            ? "id:" + h.Id
            : "pid:" + h.Pid.ToString(CultureInfo.InvariantCulture) + ":" + h.StartTimeUtc.ToString(CultureInfo.InvariantCulture);
          int existingIdx;
          if (!indexByKey.TryGetValue(key, out existingIdx)) {
            indexByKey[key] = merged.Count;
            merged.Add(h);
          } else {
            if (!String.IsNullOrEmpty(h.PrincipalSid) &&
                (String.IsNullOrEmpty(merged[existingIdx].PrincipalSid) ||
                 (String.IsNullOrEmpty(TryGetNonDerivedExplicitPrincipalSid(merged[existingIdx])) &&
                  !String.IsNullOrEmpty(TryGetNonDerivedExplicitPrincipalSid(h))))) {
              merged[existingIdx].PrincipalSid = h.PrincipalSid;
            }
            if (h.IdentityVersion > merged[existingIdx].IdentityVersion) {
              merged[existingIdx].IdentityVersion = h.IdentityVersion;
            }
          }
        }
      };
      addAll(primary);
      addAll(secondary);
      return merged;
    }

    // Merge holder lists across directories / rolling-upgrade records (including
    // confirmed-NTFS canonical 64-bit FID: <-> stray intermediate 128-bit FID128:,
    // NEVER matching 64-bit FID: on ReFS!) while NEVER adopting OriginalLabelSddl
    // or AppliedLowLabel from ANY record whose own persisted FileId is null/empty
    // or mismatched against expectedFileId / equivalentCompanionNtfsFileId or
    // conflicting FileIds across loaded records. File-ID-less legacy records still
    // contribute live Holders and WasNullDacl, preventing an old deleted directory's
    // label from ever being bound to a recreated replacement directory.
    static SharedPathState CombinePathStates(string canonical, List<SharedPathState> states, string expectedFileId = null, string equivalentCompanionNtfsFileId = null) {
      var combined = new SharedPathState { CanonicalPath = canonical };
      string authoritativeFileId = !String.IsNullOrEmpty(expectedFileId) ? expectedFileId : null;
      bool hasFileIdConflict = false;
      for (int i = 0; i < states.Count; ++i) {
        SharedPathState st = states[i];
        if (st == null || String.IsNullOrEmpty(st.FileId)) continue;
        if (String.IsNullOrEmpty(authoritativeFileId)) {
          authoritativeFileId = st.FileId;
        } else if (!FileIdMatchesAuthoritative(st.FileId, authoritativeFileId, equivalentCompanionNtfsFileId)) {
          if (String.IsNullOrEmpty(expectedFileId)) {
            if (!String.IsNullOrEmpty(equivalentCompanionNtfsFileId) &&
                String.Equals(authoritativeFileId, equivalentCompanionNtfsFileId, StringComparison.Ordinal) &&
                st.FileId.StartsWith("FID:", StringComparison.Ordinal)) {
              authoritativeFileId = st.FileId;
            } else {
              hasFileIdConflict = true;
            }
          }
        }
      }
      if (!hasFileIdConflict && !String.IsNullOrEmpty(authoritativeFileId)) {
        combined.FileId = authoritativeFileId;
      }
      bool anyAppliedLow = false;
      bool anyWasNullDacl = false;
      string chosenOriginalLabel = null;
      bool chosenLabelFromAppliedLow = false;
      for (int i = 0; i < states.Count; ++i) {
        SharedPathState st = states[i];
        if (st == null) continue;
        combined.Holders = MergeHolders(combined.Holders, st.Holders);
        if (st.WasNullDacl) anyWasNullDacl = true;
        bool hasVerifiedFileId = !String.IsNullOrEmpty(st.FileId);
        if (!hasVerifiedFileId || hasFileIdConflict) continue;
        if (String.IsNullOrEmpty(authoritativeFileId) ||
            !FileIdMatchesAuthoritative(st.FileId, authoritativeFileId, equivalentCompanionNtfsFileId)) {
          continue;
        }
        if (st.AppliedLowLabel) {
          anyAppliedLow = true;
          string candidateOriginal = st.OriginalLabelSddl != null ? st.OriginalLabelSddl : "";
          // Strictly prefer ANY verified non-launcher-applied original label
          // (including non-inheriting S:(ML;;NW;;;LW), OI-only, CI-only, ID-inherited,
          // NRNW, Medium, High, or empty default) over launcher-applied OICI/CIOI Low
          // (OC R14 #2).
          if (!chosenLabelFromAppliedLow ||
              (IsLauncherAppliedLowIntegrityLabelSddl(chosenOriginalLabel) && !IsLauncherAppliedLowIntegrityLabelSddl(candidateOriginal))) {
            chosenOriginalLabel = candidateOriginal;
            chosenLabelFromAppliedLow = true;
          }
        } else if (!chosenLabelFromAppliedLow) {
          string candidateOriginal = st.OriginalLabelSddl != null ? st.OriginalLabelSddl : "";
          if (chosenOriginalLabel == null ||
              (IsLauncherAppliedLowIntegrityLabelSddl(chosenOriginalLabel) && !IsLauncherAppliedLowIntegrityLabelSddl(candidateOriginal))) {
            chosenOriginalLabel = candidateOriginal;
          }
        }
      }
      combined.AppliedLowLabel = anyAppliedLow;
      combined.WasNullDacl = anyWasNullDacl;
      combined.OriginalLabelSddl = chosenOriginalLabel != null ? chosenOriginalLabel : "";
      return combined;
    }

    static void EnforceCombinedLabelFileId(SharedPathState state, string expectedFileId, string equivalentCompanionNtfsFileId = null) {
      if (state == null) return;
      if (String.IsNullOrEmpty(state.FileId) ||
          (!String.IsNullOrEmpty(expectedFileId) && !FileIdMatchesAuthoritative(state.FileId, expectedFileId, equivalentCompanionNtfsFileId))) {
        state.AppliedLowLabel = false;
        state.OriginalLabelSddl = "";
      } else if (!String.IsNullOrEmpty(expectedFileId)) {
        state.FileId = expectedFileId;
      }
    }

    static SecurityIdentifier GetOwnerSidFromHandle(SafeFileHandle handle, string contextLabel) {
      IntPtr ownerPtr, group, dacl, sacl, sd;
      uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
        out ownerPtr, out group, out dacl, out sacl, out sd);
      if (err != 0) {
        if (err == 5)
          throw new UnauthorizedAccessException("Access denied inspecting owner SID on pinned handle " + contextLabel);
        throw new IOException("Failed to inspect owner SID on pinned handle " + contextLabel + ": " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      }
      try {
        if (ownerPtr == IntPtr.Zero || !IsValidSid(ownerPtr))
          throw new IOException("Target directory on pinned handle has no valid owner SID: " + contextLabel);
        return new SecurityIdentifier(ownerPtr);
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    static SharedPathState LoadSharedState(string file, SecurityIdentifier workspaceOwnerSid) {
      return LoadSharedState(file, workspaceOwnerSid, null);
    }

    static SharedPathState LoadSharedState(string file, SecurityIdentifier workspaceOwnerSid, string workspacePath, SafeFileHandle workspaceHandle) {
      if (workspaceOwnerSid != null && workspaceHandle != null && !workspaceHandle.IsInvalid) {
        SharedPathState state;
        using (SafeFileHandle handle = OpenPinnedSharedStateHandle(file))
        using (var stream = new FileStream(handle, FileAccess.Read, 4096, false)) {
          VerifyTrustedSharedStateHandle(handle, file, workspaceOwnerSid, workspacePath, workspaceHandle);
          string raw = ReadBoundedUtf8FromStream(stream, MAX_SHARED_STATE_BYTES);
          state = new SimpleJsonParser(raw).ReadState();
        }
        LoadAndApplySharedStateSidHints(file, state, workspaceOwnerSid, workspacePath, workspaceHandle);
        return state;
      }
      return LoadSharedState(file, workspaceOwnerSid, workspacePath);
    }

    static SharedPathState LoadSharedState(string file, SecurityIdentifier workspaceOwnerSid, string workspacePath) {
      if (workspaceOwnerSid != null) {
        SharedPathState state;
        using (SafeFileHandle handle = OpenPinnedSharedStateHandle(file))
        using (var stream = new FileStream(handle, FileAccess.Read, 4096, false)) {
          VerifyTrustedSharedStateHandle(handle, file, workspaceOwnerSid, workspacePath);
          string raw = ReadBoundedUtf8FromStream(stream, MAX_SHARED_STATE_BYTES);
          state = new SimpleJsonParser(raw).ReadState();
        }
        LoadAndApplySharedStateSidHints(file, state, workspaceOwnerSid, workspacePath, null);
        return state;
      }
      // Orphan sweep / unknown-workspace path:
      // 1. Pre-read gate + pinned-handle verification (non-reparse, regular file,
      //    <= MAX_SHARED_STATE_BYTES, non-NULL DACL, non-broad owner/writers)
      //    followed by bounded UTF-8 read directly from THAT SAME PINNED HANDLE.
      VerifyPreReadSharedStateFile(file);
      using (SafeFileHandle handle = OpenPinnedSharedStateHandle(file))
      using (var stream = new FileStream(handle, FileAccess.Read, 4096, false)) {
        VerifyPreReadSharedStateHandle(handle, file);
        string preRaw = ReadBoundedUtf8FromStream(stream, MAX_SHARED_STATE_BYTES);
        SharedPathState state = new SimpleJsonParser(preRaw).ReadState();
        if (String.IsNullOrEmpty(state.CanonicalPath)) {
          throw new IOException("Shared sandbox state file is missing canonicalPath: " + file);
        }
        string baseName = Path.GetFileNameWithoutExtension(file);
        if (!String.IsNullOrEmpty(baseName) && baseName.StartsWith("state-", StringComparison.OrdinalIgnoreCase)) {
          string expectedHash = baseName.Substring("state-".Length);
          if (expectedHash.Length == 64 && !MatchesPathHash(state.CanonicalPath, state.FileId, expectedHash)) {
            throw new IOException("Shared sandbox state identity hash mismatch: " + file);
          }
        }
        SecurityIdentifier resolvedWorkspaceOwner = null;
        bool useLiveCanonicalPath = true;
        SafeFileHandle resolvedWsHandle = null;
        try {
          if (!String.IsNullOrEmpty(state.FileId)) {
            ByIdOpenStatus ownerFidStatus;
            if (OpenHandleByNtfsFileId(state.CanonicalPath, state.FileId, READ_CONTROL | FILE_READ_ATTRIBUTES, out resolvedWsHandle, out ownerFidStatus)) {
              resolvedWorkspaceOwner = GetOwnerSidFromHandle(resolvedWsHandle, state.FileId);
              bool oldPathMatches = false;
              try { oldPathMatches = MatchesLiveFileIdentity(state.CanonicalPath, state.FileId); }
              catch (IOException) { oldPathMatches = false; }
              catch (UnauthorizedAccessException) { oldPathMatches = false; }
              if (!oldPathMatches) useLiveCanonicalPath = false;
            } else if (ownerFidStatus == ByIdOpenStatus.ConfirmedDeletedOnMatchingVolume) {
              useLiveCanonicalPath = false;
            } else if (ownerFidStatus == ByIdOpenStatus.BlockedReparse) {
              throw new IOException("Target directory for workspace File-ID " + state.FileId + " is a reparse point; preserving recovery state");
            } else if (ownerFidStatus == ByIdOpenStatus.UnexpectedTarget) {
              throw new IOException("File-ID lookup returned unexpected or unverified target for workspace File-ID " + state.FileId + "; preserving recovery state");
            } else {
              throw new IOException("NTFS volume for workspace File-ID " + state.FileId + " is currently unavailable; preserving recovery state for remount");
            }
          } else {
            resolvedWorkspaceOwner = TryGetPathOwnerSid(state.CanonicalPath);
          }
          // 2. Post-parse full DACL validation on BOTH the exact pinned handle AND
          //    live path (or live renamed OpenFileById workspaceHandle!) against
          //    TrustedStateSids(resolvedWorkspaceOwner), then re-read bounded UTF-8
          //    from the pinned handle to detect concurrent edits.
          if (useLiveCanonicalPath) {
            VerifyTrustedSharedStateHandle(handle, file, resolvedWorkspaceOwner, state.CanonicalPath);
            VerifyTrustedSharedStateFile(file, resolvedWorkspaceOwner, state.CanonicalPath);
          } else {
            VerifyTrustedSharedStateHandle(handle, file, resolvedWorkspaceOwner, null, resolvedWsHandle);
            VerifyTrustedSharedStateFile(file, resolvedWorkspaceOwner, null, resolvedWsHandle);
          }
          stream.Position = 0;
          string postRaw = ReadBoundedUtf8FromStream(stream, MAX_SHARED_STATE_BYTES);
          if (!String.Equals(postRaw, preRaw, StringComparison.Ordinal)) {
            throw new IOException("Shared sandbox state file changed concurrently during verification: " + file);
          }
          if (useLiveCanonicalPath) {
            LoadAndApplySharedStateSidHints(file, state, resolvedWorkspaceOwner, state.CanonicalPath, null);
          } else {
            LoadAndApplySharedStateSidHints(file, state, resolvedWorkspaceOwner, null, resolvedWsHandle);
          }
        } finally {
          if (resolvedWsHandle != null) resolvedWsHandle.Dispose();
        }
        return state;
      }
    }

    // Load & verify companion state-<fid64>.sids.json on a pinned handle
    // (same owner/DACL/single-link/bounded-read guarantees as LoadSharedState),
    // validating schemaVersion, pathHash, and fileId, and hydrating explicit
    // non-derived S-1-5-21-* / S-1-12-1-* restricted-token SIDs strictly onto
    // matching live holders (pid, startTimeUtc, id) already in state.Holders (OC R14 #9).
    static void LoadAndApplySharedStateSidHints(
        string stateFile,
        SharedPathState state,
        SecurityIdentifier workspaceOwnerSid,
        string workspacePath,
        SafeFileHandle workspaceHandle) {
      if (state == null || state.Holders == null || state.Holders.Count == 0) return;
      bool needsSidHints = false;
      for (int i = 0; i < state.Holders.Count; ++i) {
        PathHolder h = state.Holders[i];
        if (h != null && String.IsNullOrEmpty(h.PrincipalSid) && IsHolderAlive(h)) {
          needsSidHints = true;
          break;
        }
      }
      if (!needsSidHints) return;
      string hintsFile = GetSharedStateSidHintsPath(stateFile);
      if (String.IsNullOrEmpty(hintsFile)) return;
      string expectedHash = ExtractStateHashFromFileName(stateFile);
      if (String.IsNullOrEmpty(expectedHash)) return;

      SharedStateSidHints hints;
      try {
        using (SafeFileHandle handle = OpenPinnedSharedStateHandle(hintsFile))
        using (var stream = new FileStream(handle, FileAccess.Read, 4096, false)) {
          ByHandleFileInformation preInfo;
          if (!GetFileInformationByHandle(handle, out preInfo)) {
            int infoErr = Marshal.GetLastWin32Error();
            throw new IOException("Failed to inspect shared sandbox state SID hints handle: " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
          }
          if (preInfo.NumberOfLinks != 1) {
            throw new IOException("Shared sandbox state file contains unexpected hard-link count: " + hintsFile);
          }
          VerifyTrustedSharedStateHandle(handle, hintsFile, workspaceOwnerSid, workspacePath, workspaceHandle);
          string raw = ReadBoundedUtf8FromStream(stream, MAX_SHARED_STATE_BYTES);
          VerifyTrustedSharedStateHandle(handle, hintsFile, workspaceOwnerSid, workspacePath, workspaceHandle);
          ByHandleFileInformation postInfo;
          if (!GetFileInformationByHandle(handle, out postInfo)) {
            int infoErr = Marshal.GetLastWin32Error();
            throw new IOException("Failed to re-inspect shared sandbox state SID hints handle: " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
          }
          if (postInfo.VolumeSerialNumber != preInfo.VolumeSerialNumber ||
              postInfo.FileIndexHigh != preInfo.FileIndexHigh ||
              postInfo.FileIndexLow != preInfo.FileIndexLow ||
              postInfo.FileSizeHigh != preInfo.FileSizeHigh ||
              postInfo.FileSizeLow != preInfo.FileSizeLow ||
              postInfo.LastWriteTimeHigh != preInfo.LastWriteTimeHigh ||
              postInfo.LastWriteTimeLow != preInfo.LastWriteTimeLow ||
              postInfo.NumberOfLinks != 1) {
            throw new IOException("Shared sandbox state SID hints file metadata changed concurrently during read: " + hintsFile);
          }
          stream.Position = 0;
          string postRaw = ReadBoundedUtf8FromStream(stream, MAX_SHARED_STATE_BYTES);
          if (!String.Equals(postRaw, raw, StringComparison.Ordinal)) {
            throw new IOException("Shared sandbox state SID hints file changed concurrently during verification: " + hintsFile);
          }
          hints = new SimpleJsonParser(raw).ReadSidHints();
        }
      } catch (FileNotFoundException) {
        return;
      } catch (DirectoryNotFoundException) {
        return;
      } catch (IOException e) {
        if (IsUntrustedSharedStateIoException(e)) return;
        throw;
      }

      if (hints == null || hints.SchemaVersion != SHARED_STATE_SID_HINTS_SCHEMA_VERSION) return;
      if (String.IsNullOrEmpty(hints.PathHash) || !String.Equals(hints.PathHash, expectedHash, StringComparison.OrdinalIgnoreCase)) return;
      if (!String.IsNullOrEmpty(state.FileId)) {
        if (String.IsNullOrEmpty(hints.FileId) || !String.Equals(hints.FileId, state.FileId, StringComparison.Ordinal)) {
          return;
        }
      } else if (!String.IsNullOrEmpty(hints.FileId)) {
        return;
      }
      if (hints.Holders == null || hints.Holders.Count == 0) return;

      for (int i = 0; i < hints.Holders.Count; ++i) {
        SharedStateSidHintEntry entry = hints.Holders[i];
        if (entry == null || entry.Pid <= 0 || String.IsNullOrEmpty(entry.Sid)) continue;
        SecurityIdentifier parsedSid;
        try {
          parsedSid = new SecurityIdentifier(entry.Sid);
        } catch (ArgumentException) {
          continue;
        }
        if (!IsDomainOrAccountSid(parsedSid) || IsBroadAppContainerOrUntrustedSid(parsedSid)) continue;
        for (int j = 0; j < state.Holders.Count; ++j) {
          PathHolder h = state.Holders[j];
          if (h == null) continue;
          if (h.Pid != entry.Pid || h.StartTimeUtc != entry.StartTimeUtc) continue;
          string holderId = h.Id != null ? h.Id : "";
          string entryId = entry.Id != null ? entry.Id : "";
          if (!String.Equals(holderId, entryId, StringComparison.Ordinal)) continue;
          if (!IsHolderAlive(h)) continue;
          if (String.IsNullOrEmpty(h.PrincipalSid)) {
            h.PrincipalSid = parsedSid.Value;
          }
        }
      }
    }

    static void DeleteStateFileDirect(string stateFile) {
      if (String.IsNullOrEmpty(stateFile)) return;
      try {
        File.Delete(stateFile);
      } catch (FileNotFoundException) {
      } catch (DirectoryNotFoundException) {
      }
    }

    static void DeleteSharedStateSidHintsDirect(string stateFile) {
      string hintsFile = GetSharedStateSidHintsPath(stateFile);
      if (String.IsNullOrEmpty(hintsFile)) return;
      DeleteStateFileDirect(hintsFile);
    }

    static void SaveSharedStateSidHintsFile(
        string stateFile,
        SharedStateSidHints hints,
        FileSecurity fileSecurity,
        SecurityIdentifier workspaceOwnerSid,
        string workspacePath,
        SafeFileHandle workspaceHandle) {
      string hintsFile = GetSharedStateSidHintsPath(stateFile);
      if (String.IsNullOrEmpty(hintsFile) || hints == null) return;
      string hintsTmp = hintsFile + "." + Guid.NewGuid().ToString("N") + ".tmp";
      byte[] hintsData = Encoding.UTF8.GetBytes(SerializeSharedStateSidHints(hints));
      bool hasWorkspaceHandle = workspaceHandle != null && !workspaceHandle.IsInvalid;
      try {
        using (var stream = new FileStream(hintsTmp, FileMode.CreateNew, FileSystemRights.Write, FileShare.None, 4096, FileOptions.None, fileSecurity)) {
          stream.Write(hintsData, 0, hintsData.Length);
          stream.Flush(true);
        }
        bool hintsExisted = true;
        try {
          if (hasWorkspaceHandle) {
            VerifyTrustedSharedStateFile(hintsFile, workspaceOwnerSid, workspacePath, workspaceHandle);
          } else if (String.IsNullOrEmpty(workspacePath)) {
            VerifyTrustedSharedStateFile(hintsFile, workspaceOwnerSid);
          } else {
            VerifyTrustedSharedStateFile(hintsFile, workspaceOwnerSid, workspacePath);
          }
        } catch (FileNotFoundException) {
          hintsExisted = false;
        } catch (DirectoryNotFoundException) {
          hintsExisted = false;
        }
        uint moveFlags = hintsExisted
          ? (MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)
          : MOVEFILE_WRITE_THROUGH;
        if (!MoveFileExW(hintsTmp, hintsFile, moveFlags)) {
          int moveErr = Marshal.GetLastWin32Error();
          if (moveErr == 5)
            throw new UnauthorizedAccessException("Access denied atomically publishing shared sandbox state SID hints file: " + hintsFile);
          throw new IOException("Failed to atomically publish shared sandbox state SID hints file " + hintsFile + ": " + new Win32Exception(moveErr).Message, new Win32Exception(moveErr));
        }
      } finally {
        try { DeleteStateFileDirect(hintsTmp); } catch {}
      }
    }

    static void CleanupStaleSharedStateSidHints(
        string stateFile,
        SecurityIdentifier workspaceOwnerSid,
        string workspacePath,
        SafeFileHandle workspaceHandle) {
      string hintsFile = GetSharedStateSidHintsPath(stateFile);
      if (String.IsNullOrEmpty(hintsFile)) return;
      bool hasWorkspaceHandle = workspaceHandle != null && !workspaceHandle.IsInvalid;
      try {
        if (hasWorkspaceHandle) {
          VerifyTrustedSharedStateFile(hintsFile, workspaceOwnerSid, workspacePath, workspaceHandle);
        } else if (String.IsNullOrEmpty(workspacePath)) {
          VerifyTrustedSharedStateFile(hintsFile, workspaceOwnerSid);
        } else {
          VerifyTrustedSharedStateFile(hintsFile, workspaceOwnerSid, workspacePath);
        }
      } catch (FileNotFoundException) {
        return;
      } catch (DirectoryNotFoundException) {
        return;
      } catch (IOException e) {
        if (IsUntrustedSharedStateIoException(e)) return;
        throw;
      }
      DeleteStateFileDirect(hintsFile);
    }

    static void TrySweepOrphanSidHintsFile(string directory, string hintsPath, string pathHash) {
      if (String.IsNullOrEmpty(directory) || String.IsNullOrEmpty(hintsPath) || String.IsNullOrEmpty(pathHash)) return;
      Serialized("Path-" + pathHash, delegate {
        string primaryStatePath = SharedStateFile(directory, pathHash);
        bool primaryAbsent = false;
        try {
          using (SafeFileHandle h = OpenPinnedSharedStateHandle(primaryStatePath)) {
          }
        } catch (FileNotFoundException) {
          primaryAbsent = true;
        } catch (DirectoryNotFoundException) {
          primaryAbsent = true;
        } catch (UnauthorizedAccessException) {
          return;
        } catch (IOException) {
          return;
        }
        if (!primaryAbsent) return;
        try {
          DeleteStateFileDirect(hintsPath);
        } catch (UnauthorizedAccessException) {
        } catch (IOException) {
        }
      });
    }

    // Attempt to open and validate a shared state file directly via
    // OpenPinnedSharedStateHandle (CreateFileW) WITHOUT File.Exists gating
    // (which in .NET Framework 4.8 returns false on Win32 access/I/O errors!).
    // Returns null ONLY on genuine absence (FileNotFoundException /
    // DirectoryNotFoundException); ALWAYS propagates UnauthorizedAccessException
    // (ERROR_ACCESS_DENIED = 5) and transient IOException fail-closed.
    static SharedPathState TryLoadSharedState(string file, SecurityIdentifier workspaceOwnerSid, string workspacePath, SafeFileHandle workspaceHandle = null) {
      try {
        return LoadSharedState(file, workspaceOwnerSid, workspacePath, workspaceHandle);
      } catch (FileNotFoundException) {
        return null;
      } catch (DirectoryNotFoundException) {
        return null;
      }
    }

    // Deterministically derive a Tier 3 synthetic restricted-token SID from a
    // unique per-invocation UnitFlow.<guid> profile name via SHA-256 so peer
    // accounts reading legacy-compatible {pid, startTimeUtc, id} NTFS state
    // records can recognize live overlapping restricted-token SIDs without
    // extra JSON fields or reading another user's private .acl journal!
    static SecurityIdentifier TryDeriveRestrictedTokenSid(string profile) {
      if (String.IsNullOrEmpty(profile) || !profile.StartsWith("UnitFlow.", StringComparison.Ordinal)) return null;
      using (var sha = SHA256.Create()) {
        byte[] digest = sha.ComputeHash(Encoding.UTF8.GetBytes("UnitFlow-RestrictedToken-SID:" + profile));
        return new SecurityIdentifier(String.Format(
          CultureInfo.InvariantCulture,
          "S-1-5-21-{0}-{1}-{2}-{3}",
          BitConverter.ToUInt32(digest, 0),
          BitConverter.ToUInt32(digest, 4),
          BitConverter.ToUInt32(digest, 8),
          BitConverter.ToUInt32(digest, 12)));
      }
    }

    // Collect verified active UnitFlow sandbox/restricted SIDs from already-loaded
    // trusted shared-state holders (via BOTH explicit PrincipalSid on ReFS AND
    // deterministic TryDeriveRestrictedTokenSid(h.Id) on legacy-compatible NTFS
    // state records) AND this user's own active .acl journals so synthetic
    // S-1-5-21-* restricted-token SIDs on overlapping launches never trigger
    // ERROR_NONE_MAPPED (1332) failures during strict state-file DACL publication,
    // while unknown S-1-5-21-* domain/account SIDs still fail closed.
    static HashSet<string> CollectKnownActiveSandboxSids(SharedPathState state, string workspacePath) {
      var sids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
      if (state != null && state.Holders != null) {
        for (int i = 0; i < state.Holders.Count; ++i) {
          PathHolder h = state.Holders[i];
          if (h == null || String.IsNullOrEmpty(h.Id) || !h.Id.StartsWith("UnitFlow.", StringComparison.Ordinal)) continue;
          if (!String.IsNullOrEmpty(h.PrincipalSid)) {
            try {
              var sid = new SecurityIdentifier(h.PrincipalSid);
              if (!IsBroadAppContainerOrUntrustedSid(sid)) {
                sids.Add(sid.Value);
              }
            } catch (ArgumentException) {}
          }
          SecurityIdentifier derivedSid = TryDeriveRestrictedTokenSid(h.Id);
          if (derivedSid != null && !IsBroadAppContainerOrUntrustedSid(derivedSid)) {
            sids.Add(derivedSid.Value);
          }
        }
      }
      string ownPath = !String.IsNullOrEmpty(workspacePath)
        ? workspacePath
        : (state != null ? state.CanonicalPath : null);
      if (!String.IsNullOrEmpty(ownPath)) {
        HashSet<string> ownSids = CollectOwnActiveInvocationSids(TryGetVerifiedUserGrantsDir(), ownPath);
        foreach (string s in ownSids) sids.Add(s);
      }
      return sids;
    }

    static void SaveSharedState(string file, SharedPathState state, SecurityIdentifier workspaceOwnerSid, string workspacePath = null, SafeFileHandle workspaceHandle = null, bool legacyCompat = false) {
      string tmp = file + "." + Guid.NewGuid().ToString("N") + ".tmp";
      // On confirmed NTFS (canonical 64-bit FID:), ALWAYS emit legacy-compatible
      // holder JSON so old and new binaries share ONE single state-<fid64>.json
      // file in BOTH old->new and new->old orders with ZERO mirror-write window!
      // On confirmed ReFS (128-bit FID128:), emit full modern holder JSON
      // preserving principalSid and identityVersion (OC R12 #16).
      bool effectiveLegacyCompat = legacyCompat || IsNtfsCanonical64FileId(state != null ? state.FileId : null);
      byte[] data = Encoding.UTF8.GetBytes(SerializeSharedState(state, effectiveLegacyCompat));
      bool userDirectoryOnly = IsPathInUserGrantsDirectory(file);
      FileSecurity fileSecurity = BuildWorkspaceBoundStateFileSecurity(workspaceOwnerSid, userDirectoryOnly);
      bool existedBefore = SharedStateFileMayExist(file);
      if (existedBefore) {
        if (workspaceHandle != null && !workspaceHandle.IsInvalid) {
          VerifyTrustedSharedStateFile(file, workspaceOwnerSid, workspacePath, workspaceHandle);
        } else if (String.IsNullOrEmpty(workspacePath)) {
          VerifyTrustedSharedStateFile(file, workspaceOwnerSid);
        } else {
          VerifyTrustedSharedStateFile(file, workspaceOwnerSid, workspacePath);
        }
        // Preserve legitimate cross-account creator's access when updating a
        // live machine-wide state record: grant FullControl ONLY to SYSTEM,
        // Administrators, or a verified individual-user workspaceOwnerSid; grant
        // any other verified individual-user creator strictly least-privilege
        // AUTHORIZED_USER_STATE_FILE_RIGHTS (NO WRITE_DAC / WRITE_OWNER /
        // FullControl) and NEVER grant any ACE to a non-admin group SID.
        if (!userDirectoryOnly) {
          SecurityIdentifier existingOwner = GetOwnerSid(file);
          if (existingOwner != null && !IsBroadUntrustedPrincipal(existingOwner) &&
              IsTrustedWorkspaceOwnerSid(existingOwner, true)) {
            bool privilegedOwner =
              existingOwner.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
              existingOwner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
              (workspaceOwnerSid != null && IsTrustedWorkspaceOwnerSid(workspaceOwnerSid, true) && existingOwner.Equals(workspaceOwnerSid));
            if (privilegedOwner) {
              fileSecurity.AddAccessRule(new FileSystemAccessRule(existingOwner, FileSystemRights.FullControl, AccessControlType.Allow));
            } else {
              fileSecurity.AddAccessRule(new FileSystemAccessRule(existingOwner, AUTHORIZED_USER_STATE_FILE_RIGHTS, AccessControlType.Allow));
            }
          }
        }
      }
      if (!userDirectoryOnly) {
        HashSet<string> knownActiveSandboxSids = CollectKnownActiveSandboxSids(state, workspacePath);
        if (!String.IsNullOrEmpty(workspacePath)) {
          AddAuthorizedWorkspaceUserStateRules(fileSecurity, workspacePath, workspaceOwnerSid, knownActiveSandboxSids);
        } else if (workspaceHandle != null && !workspaceHandle.IsInvalid) {
          AddAuthorizedWorkspaceUserStateRulesOnHandle(fileSecurity, workspaceHandle, workspaceOwnerSid, knownActiveSandboxSids);
        }
      }
      // When writing strictly 3-field legacy-compatible NTFS state-<fid64>.json,
      // persist currently-live holders' non-derived explicit S-1-5-21-* / S-1-12-1-*
      // restricted-token SIDs into companion state-<fid64>.sids.json atomically
      // BEFORE publishing state-<fid64>.json (and BEFORE retiring any state-<fid128>.json).
      // When zero live non-derived explicit SIDs remain (or writing full ReFS state),
      // delete any stale trusted .sids.json AFTER publishing the primary state file (OC R14 #9).
      SharedStateSidHints sidHints = effectiveLegacyCompat ? BuildSharedStateSidHints(file, state) : null;
      bool hasSidHints = sidHints != null && sidHints.Holders.Count > 0;
      try {
        using (var stream = new FileStream(tmp, FileMode.CreateNew, FileSystemRights.Write, FileShare.None, 4096, FileOptions.None, fileSecurity)) {
          stream.Write(data, 0, data.Length);
          stream.Flush(true);
        }
        if (SharedStateFileMayExist(file)) {
          if (workspaceHandle != null && !workspaceHandle.IsInvalid) {
            VerifyTrustedSharedStateFile(file, workspaceOwnerSid, workspacePath, workspaceHandle);
          } else if (String.IsNullOrEmpty(workspacePath)) {
            VerifyTrustedSharedStateFile(file, workspaceOwnerSid);
          } else {
            VerifyTrustedSharedStateFile(file, workspaceOwnerSid, workspacePath);
          }
        }
        if (hasSidHints) {
          SaveSharedStateSidHintsFile(file, sidHints, fileSecurity, workspaceOwnerSid, workspacePath, workspaceHandle);
        }
        // Always publish via MoveFileExW directly (NEVER File.Replace/ReplaceFileW,
        // which preserves the OLD destination DACL and silently discards newly
        // added authorized-user ACEs and OWNER RIGHTS S-1-3-4 from tmp!).
        if (!MoveFileExW(tmp, file, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
          int moveErr = Marshal.GetLastWin32Error();
          if (moveErr == 5)
            throw new UnauthorizedAccessException("Access denied atomically replacing shared sandbox state file: " + file);
          throw new IOException("Failed to atomically replace shared sandbox state file: " + new Win32Exception(moveErr).Message, new Win32Exception(moveErr));
        }
        if (!hasSidHints) {
          CleanupStaleSharedStateSidHints(file, workspaceOwnerSid, workspacePath, workspaceHandle);
        }
      } finally {
        try { File.Delete(tmp); } catch {}
      }
    }

    static string SharedStateFile(string sharedDirectory, string pathHash) {
      return Path.Combine(sharedDirectory, "state-" + pathHash + ".json");
    }

    // Restore ONLY the Mandatory Integrity Label (LABEL_SECURITY_INFORMATION)
    // on the 1 -> 0 transition, and ONLY when the live File-ID still matches
    // state.FileId (never applying a stale label onto a replacement directory).
    // When state.FileId is verified, RestoreMandatoryLabelPinned restores via
    // pinned handle and falls back to OpenFileById if oldPath returns 5/2/3/reparse/mismatch.
    // NEVER overwrite the workspace DACL so unrelated administrator ACL changes
    // made during the workload are preserved intact.
    static void RestoreSharedPathOriginals(string targetPath, SharedPathState state) {
      if (state == null) return;
      if (state.AppliedLowLabel) {
        if (!String.IsNullOrEmpty(state.FileId)) {
          RestoreMandatoryLabelPinned(targetPath, state.OriginalLabelSddl, state.FileId);
          return;
        }
        if (!MatchesLiveFileIdentity(targetPath, state.FileId)) return;
        RestoreMandatoryLabel(targetPath, state.OriginalLabelSddl);
      }
    }

    static bool TryProbeMatchesLiveFileIdentity(string targetPath, string expectedFileId) {
      if (String.IsNullOrEmpty(targetPath) || String.IsNullOrEmpty(expectedFileId)) return false;
      try {
        return MatchesLiveFileIdentity(targetPath, expectedFileId);
      } catch (UnauthorizedAccessException) {
        return false;
      } catch (IOException) {
        return false;
      }
    }

    static void SerializedPathHashList(List<string> orderedHashes, int index, Action operation) {
      if (index >= orderedHashes.Count) {
        operation();
        return;
      }
      Serialized("Path-" + orderedHashes[index], delegate {
        SerializedPathHashList(orderedHashes, index + 1, operation);
      });
    }

    static void SerializedPathHashes(string primaryHash, string secondaryHash, Action operation) {
      SerializedPathHashes(primaryHash, secondaryHash, null, operation);
    }

    static void SerializedPathHashes(string primaryHash, string secondaryHash, string tertiaryHash, Action operation) {
      var ordered = new List<string>(3);
      string[] candidates = new string[] { primaryHash, secondaryHash, tertiaryHash };
      for (int i = 0; i < candidates.Length; ++i) {
        string h = candidates[i];
        if (String.IsNullOrEmpty(h)) continue;
        bool dup = false;
        for (int j = 0; j < ordered.Count; ++j) {
          if (String.Equals(ordered[j], h, StringComparison.OrdinalIgnoreCase)) {
            dup = true;
            break;
          }
        }
        if (!dup) ordered.Add(h);
      }
      if (ordered.Count == 0) {
        operation();
        return;
      }
      ordered.Sort(StringComparer.Ordinal);
      SerializedPathHashList(ordered, 0, operation);
    }

    static List<PathHolder> PruneLiveHolders(List<PathHolder> holders, string excludeId) {
      var live = new List<PathHolder>();
      for (int i = 0; i < holders.Count; ++i) {
        PathHolder h = holders[i];
        if (!String.IsNullOrEmpty(excludeId) && h.Id == excludeId) continue;
        if (IsHolderAlive(h)) live.Add(h);
      }
      return live;
    }

    static void VerifyLiveHandleMatchesExpectedFileId(string path, string expectedFileId) {
      if (String.IsNullOrEmpty(expectedFileId)) return;
      using (SafeFileHandle handle = CreateFileW(
        path,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero)) {
        if (handle.IsInvalid) {
          int openErr = Marshal.GetLastWin32Error();
          if (openErr == 5)
            throw new UnauthorizedAccessException("Access denied verifying expected File-ID " + expectedFileId + " on " + path);
          throw new IOException("Target directory disappeared or became inaccessible while verifying expected File-ID " + expectedFileId + " on " + path + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
        }
        ByHandleFileInformation info;
        if (!GetFileInformationByHandle(handle, out info)) {
          int infoErr = Marshal.GetLastWin32Error();
          if (infoErr == 5)
            throw new UnauthorizedAccessException("Access denied inspecting attributes while verifying expected File-ID " + expectedFileId + " on " + path);
          throw new IOException("Failed to inspect attributes while verifying expected File-ID " + expectedFileId + " on " + path + ": " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
        }
        if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
          throw new IOException("Reparse point in sandbox target while verifying expected File-ID " + expectedFileId + ": " + path);
        if (!HandleMatchesExpectedFileIdentity(handle, info, expectedFileId))
          throw new IOException("Target directory File-ID changed (expected " + expectedFileId + ") during locked shared state acquisition on " + path);
      }
    }

    static bool IsSharedStateNullDacl(string sharedDirectory, string workspace, string expectedFileId = null) {
      if (String.IsNullOrEmpty(sharedDirectory) || String.IsNullOrEmpty(workspace)) return false;
      string liveFid = null;
      string liveCompanionFid = null;
      if (!String.IsNullOrEmpty(expectedFileId)) {
        try { TryGetNtfsFileIdentities(workspace, out liveFid, out liveCompanionFid); }
        catch (UnauthorizedAccessException) { liveFid = null; liveCompanionFid = null; }
        catch (IOException) { liveFid = null; liveCompanionFid = null; }
      } else {
        SecurityIdentifier workspaceOwnerProbe = TryGetPathOwnerSid(workspace);
        if (workspaceOwnerProbe == null) return false;
        TryGetNtfsFileIdentities(workspace, out liveFid, out liveCompanionFid);
      }
      string fileId = !String.IsNullOrEmpty(expectedFileId) ? expectedFileId : liveFid;
      string companionFileId = null;
      if (!String.IsNullOrEmpty(expectedFileId)) {
        if (!String.IsNullOrEmpty(liveFid) && String.Equals(liveFid, expectedFileId, StringComparison.Ordinal)) {
          companionFileId = liveCompanionFid;
        } else if (expectedFileId.StartsWith("FID128:", StringComparison.Ordinal) &&
                   !String.IsNullOrEmpty(liveCompanionFid) &&
                   String.Equals(liveCompanionFid, expectedFileId, StringComparison.Ordinal) &&
                   !String.IsNullOrEmpty(liveFid) &&
                   liveFid.StartsWith("FID:", StringComparison.Ordinal)) {
          fileId = liveFid;
          companionFileId = expectedFileId;
        } else {
          string byId128, byId64;
          TryDiscoverCompanionNtfsFileIdsById(workspace, expectedFileId, out byId128, out byId64);
          if (!String.IsNullOrEmpty(byId128) && !String.IsNullOrEmpty(byId64)) {
            if (String.Equals(byId64, expectedFileId, StringComparison.Ordinal)) {
              companionFileId = byId128;
            } else if (String.Equals(byId128, expectedFileId, StringComparison.Ordinal)) {
              fileId = byId64;
              companionFileId = byId128;
            }
          }
        }
      } else {
        companionFileId = liveCompanionFid;
      }
      string pathHash = !String.IsNullOrEmpty(fileId) ? PathStateHashFromFileId(fileId) : LegacyPathStateHash(workspace);
      string companionHash = !String.IsNullOrEmpty(companionFileId) ? PathStateHashFromFileId(companionFileId) : null;
      bool checkCompanion = !String.IsNullOrEmpty(companionHash) &&
        !String.Equals(companionHash, pathHash, StringComparison.OrdinalIgnoreCase);
      string legacyHash = LegacyPathStateHash(workspace);
      bool checkLegacy = !String.IsNullOrEmpty(legacyHash) &&
        !String.Equals(legacyHash, pathHash, StringComparison.OrdinalIgnoreCase) &&
        (!checkCompanion || !String.Equals(legacyHash, companionHash, StringComparison.OrdinalIgnoreCase));
      bool wasNull = false;
      SerializedPathHashes(pathHash, companionHash, legacyHash, delegate {
        SafeFileHandle liveWsHandle = null;
        try {
          SecurityIdentifier workspaceOwner = null;
          string lookupFileId = !String.IsNullOrEmpty(expectedFileId) ? expectedFileId : fileId;
          bool liveMatchesExpected = !String.IsNullOrEmpty(lookupFileId) &&
            (FileIdMatchesAuthoritative(lookupFileId, liveFid, liveCompanionFid) ||
             TryProbeMatchesLiveFileIdentity(workspace, lookupFileId));
          if (!String.IsNullOrEmpty(lookupFileId) && !liveMatchesExpected) {
            ByIdOpenStatus byIdStatus;
            if (OpenHandleByNtfsFileId(workspace, lookupFileId, READ_CONTROL | FILE_READ_ATTRIBUTES, out liveWsHandle, out byIdStatus)) {
              workspaceOwner = GetOwnerSidFromHandle(liveWsHandle, lookupFileId);
            } else if (byIdStatus == ByIdOpenStatus.ConfirmedDeletedOnMatchingVolume) {
              return;
            } else if (byIdStatus == ByIdOpenStatus.BlockedReparse) {
              throw new IOException("Target directory for workspace File-ID " + lookupFileId + " is a reparse point; preserving recovery state");
            } else if (byIdStatus == ByIdOpenStatus.UnexpectedTarget) {
              throw new IOException("File-ID lookup returned unexpected or unverified target for workspace File-ID " + lookupFileId + "; preserving recovery state");
            } else {
              throw new IOException("Volume for workspace File-ID " + lookupFileId + " is currently unavailable; preserving recovery state for remount");
            }
          } else {
            workspaceOwner = TryGetPathOwnerSid(workspace);
          }
          if (workspaceOwner == null) return;
          List<string> dirs = CollectStateDirectories(sharedDirectory);
          for (int i = 0; i < dirs.Count; ++i) {
            string stateFile = SharedStateFile(dirs[i], pathHash);
            SharedPathState state = TryLoadSharedState(stateFile, workspaceOwner, workspace, liveWsHandle);
            if (state != null && MatchesPathIdentity(state, workspace, fileId, companionFileId) && state.WasNullDacl) {
              wasNull = true;
              return;
            }
            if (checkCompanion) {
              string companionFile = SharedStateFile(dirs[i], companionHash);
              SharedPathState companionState = TryLoadSharedState(companionFile, workspaceOwner, workspace, liveWsHandle);
              if (companionState != null && MatchesPathIdentity(companionState, workspace, fileId, companionFileId) && companionState.WasNullDacl) {
                wasNull = true;
                return;
              }
            }
            if (checkLegacy) {
              string legacyFile = SharedStateFile(dirs[i], legacyHash);
              SharedPathState legacyState = TryLoadSharedState(legacyFile, workspaceOwner, workspace, liveWsHandle);
              if (legacyState != null && MatchesLegacyPathState(legacyState, workspace, fileId, companionFileId) && legacyState.WasNullDacl) {
                wasNull = true;
                return;
              }
            }
          }
        } finally {
          if (liveWsHandle != null) liveWsHandle.Dispose();
        }
      });
      return wasNull;
    }

    // Maintain ONE SINGLE canonical reference-counted shared state record per
    // filesystem File-ID target identity across BOTH adminSharedDir
    // (%ProgramData%\UnitFlow\grants when verified admin-owned) AND userDir
    // (%LOCALAPPDATA%\UnitFlow\grants\<SID>):
    // - Confirmed "NTFS": canonical 64-bit FID: (writing ONE legacy-compatible
    //   state-<fid64>.json file readable by pre-upgrade AND new binaries in
    //   BOTH old->new and new->old orders, while reading/merging/retiring any
    //   stray intermediate state-<fid128>.json file if present — ZERO mirror write!).
    // - Confirmed "ReFS": strictly 128-bit FID128: (NEVER 64-bit on ReFS!).
    // - When expectedFileId is supplied (secondary targets, DSH R16 #13): verify
    //   HandleMatchesExpectedFileIdentity on a pinned handle BEFORE registering
    //   any holder (failing closed with IOException on A -> B replacement!).
    static SharedPathState AcquirePathState(string sharedDirectory, string workspace, string profile, bool setLabel, string principalSid = null, string expectedFileId = null) {
      string canonical = NormalizedExactPath(workspace);
      string fileId;
      string companionFileId;
      TryGetNtfsFileIdentities(workspace, out fileId, out companionFileId, expectedFileId);
      if (!String.IsNullOrEmpty(expectedFileId) &&
          (String.IsNullOrEmpty(fileId) || !String.Equals(fileId, expectedFileId, StringComparison.Ordinal))) {
        throw new IOException("Target directory File-ID mismatch before shared state acquisition (expected " + expectedFileId + "): " + workspace);
      }
      if (setLabel && String.IsNullOrEmpty(fileId)) {
        throw new IOException("Refusing to lower workspace mandatory integrity label without a verified NTFS File-ID: " + workspace);
      }
      string pathHash = !String.IsNullOrEmpty(fileId) ? PathStateHashFromFileId(fileId) : LegacyPathStateHash(workspace);
      string companionHash = !String.IsNullOrEmpty(companionFileId) ? PathStateHashFromFileId(companionFileId) : null;
      bool checkCompanion = !String.IsNullOrEmpty(companionHash) &&
        !String.Equals(companionHash, pathHash, StringComparison.OrdinalIgnoreCase);
      string legacyHash = LegacyPathStateHash(workspace);
      bool checkLegacy = !String.IsNullOrEmpty(legacyHash) &&
        !String.Equals(legacyHash, pathHash, StringComparison.OrdinalIgnoreCase) &&
        (!checkCompanion || !String.Equals(legacyHash, companionHash, StringComparison.OrdinalIgnoreCase));
      SharedPathState result = null;
      SerializedPathHashes(pathHash, companionHash, legacyHash, delegate {
        string pinnedExpectedFid = !String.IsNullOrEmpty(expectedFileId) ? expectedFileId : fileId;
        if (!String.IsNullOrEmpty(pinnedExpectedFid)) {
          VerifyLiveHandleMatchesExpectedFileId(workspace, pinnedExpectedFid);
        }
        SecurityIdentifier workspaceOwner = GetPathOwnerSid(workspace);
        string adminSharedDir = TryGetVerifiedAdminSharedGrantsDir();
        string targetDir = sharedDirectory;
        string targetFile = SharedStateFile(targetDir, pathHash);
        List<string> candidateDirs = CollectStateDirectories(sharedDirectory);
        var loadedStates = new List<SharedPathState>();
        var loadedFiles = new List<string>();
        for (int i = 0; i < candidateDirs.Count; ++i) {
          string candidateFile = SharedStateFile(candidateDirs[i], pathHash);
          SharedPathState loaded = TryLoadSharedState(candidateFile, workspaceOwner, workspace);
          if (loaded != null) {
            if (!MatchesPathIdentity(loaded, workspace, fileId, companionFileId)) {
              throw new IOException("Shared sandbox state canonical path mismatch for " + workspace);
            }
            loaded.Holders = PruneLiveHolders(loaded.Holders, profile);
            loadedStates.Add(loaded);
            loadedFiles.Add(candidateFile);
          }
          if (checkCompanion) {
            string companionFile = SharedStateFile(candidateDirs[i], companionHash);
            SharedPathState companionLoaded = TryLoadSharedState(companionFile, workspaceOwner, workspace);
            if (companionLoaded != null) {
              if (!MatchesPathIdentity(companionLoaded, workspace, fileId, companionFileId)) {
                throw new IOException("Shared sandbox state companion NTFS identity mismatch for " + workspace);
              }
              companionLoaded.Holders = PruneLiveHolders(companionLoaded.Holders, profile);
              loadedStates.Add(companionLoaded);
              loadedFiles.Add(companionFile);
            }
          }
          if (checkLegacy) {
            string legacyFile = SharedStateFile(candidateDirs[i], legacyHash);
            SharedPathState legacyLoaded = TryLoadSharedState(legacyFile, workspaceOwner, workspace);
            if (legacyLoaded != null && MatchesLegacyPathState(legacyLoaded, workspace, fileId, companionFileId)) {
              legacyLoaded.Holders = PruneLiveHolders(legacyLoaded.Holders, profile);
              loadedStates.Add(legacyLoaded);
              loadedFiles.Add(legacyFile);
            }
          }
        }

        bool existed = loadedStates.Count > 0;
        SharedPathState state;
        if (!existed) {
          state = new SharedPathState { CanonicalPath = canonical, FileId = fileId };
          if (!String.IsNullOrEmpty(fileId)) {
            state.OriginalLabelSddl = GetMandatoryLabelSddlPinned(workspace, fileId);
          } else {
            state.OriginalLabelSddl = GetMandatoryLabelSddl(workspace);
          }
          state.AppliedLowLabel = false;
          state.WasNullDacl = IsNullDacl(workspace);
        } else {
          state = CombinePathStates(canonical, loadedStates, fileId, companionFileId);
          EnforceCombinedLabelFileId(state, fileId, companionFileId);
          if (state.Holders.Count == 0 && state.AppliedLowLabel && !setLabel) {
            if (MatchesLiveFileIdentity(workspace, state.FileId)) {
              RestoreSharedPathOriginals(workspace, state);
            }
            state.AppliedLowLabel = false;
          } else if (setLabel && !state.AppliedLowLabel) {
            state.OriginalLabelSddl = GetMandatoryLabelSddlPinned(workspace, fileId);
          }
          if (String.IsNullOrEmpty(state.FileId) && !setLabel) {
            // Never bind an unverified File-ID-less legacy integrity label onto live fileId.
            state.AppliedLowLabel = false;
            state.OriginalLabelSddl = "";
          }
          if (!String.IsNullOrEmpty(fileId)) state.FileId = fileId;
        }

        int selfPid;
        long selfStartTicks;
        using (var self = Process.GetCurrentProcess()) {
          selfPid = self.Id;
          selfStartTicks = self.StartTime.ToUniversalTime().Ticks;
        }
        state.Holders.Add(new PathHolder { Pid = selfPid, StartTimeUtc = selfStartTicks, Id = profile, PrincipalSid = principalSid, IdentityVersion = CURRENT_IDENTITY_VERSION });
        if (setLabel) {
          if (String.IsNullOrEmpty(state.FileId)) {
            throw new IOException("Refusing to persist Low Integrity holder state without a verified NTFS File-ID: " + workspace);
          }
          state.AppliedLowLabel = true;
        }
        if (!String.IsNullOrEmpty(expectedFileId) &&
            !String.Equals(state.FileId, expectedFileId, StringComparison.Ordinal)) {
          throw new IOException("Refusing to persist shared state with mismatched File-ID (expected " + expectedFileId + "): " + workspace);
        }

        // Write ONE SINGLE canonical state file (state-<fid64>.json in
        // legacy-compatible JSON on confirmed NTFS; state-<fid128>.json on
        // confirmed ReFS) — ZERO dual-file mirror-write failure window!
        string savedFile = targetFile;
        if (adminSharedDir != null &&
            !String.Equals(CanonicalTargetPath(adminSharedDir), CanonicalTargetPath(targetDir), StringComparison.Ordinal)) {
          string adminFile = SharedStateFile(adminSharedDir, pathHash);
          try {
            SaveSharedState(adminFile, state, workspaceOwner, workspace);
            savedFile = adminFile;
          } catch (UnauthorizedAccessException) {
            SaveSharedState(targetFile, state, workspaceOwner, workspace);
          } catch (IOException) {
            SaveSharedState(targetFile, state, workspaceOwner, workspace);
          }
        } else {
          SaveSharedState(targetFile, state, workspaceOwner, workspace);
        }

        string canonicalSaved = CanonicalTargetPath(savedFile);
        for (int i = 0; i < loadedFiles.Count; ++i) {
          if (!String.Equals(CanonicalTargetPath(loadedFiles[i]), canonicalSaved, StringComparison.Ordinal)) {
            CleanupStaleSharedStateSidHints(loadedFiles[i], workspaceOwner, workspace, null);
            try { File.Delete(loadedFiles[i]); }
            catch (FileNotFoundException) {}
            catch (DirectoryNotFoundException) {}
          }
        }
        result = state;
      });
      return result;
    }

    static void ReleasePathState(string sharedDirectory, string workspace, string profile, bool legacyRestoreLabel, string legacyOriginalLabel, string expectedFileId = null) {
      string canonical = NormalizedExactPath(workspace);
      string liveFileId = null;
      string liveCompanionFileId = null;
      if (!String.IsNullOrEmpty(expectedFileId)) {
        // When we hold a verified expectedFileId, an unreadable (ERROR_ACCESS_DENIED = 5)
        // or reparse replacement at oldPath MUST NOT abort release before OpenFileById
        // resolves and restores the real original directory!
        try { TryGetNtfsFileIdentities(workspace, out liveFileId, out liveCompanionFileId); }
        catch (UnauthorizedAccessException) { liveFileId = null; liveCompanionFileId = null; }
        catch (IOException) { liveFileId = null; liveCompanionFileId = null; }
      } else {
        TryGetNtfsFileIdentities(workspace, out liveFileId, out liveCompanionFileId);
      }
      string targetFileId = !String.IsNullOrEmpty(expectedFileId) ? expectedFileId : liveFileId;
      string companionFileId = null;
      if (!String.IsNullOrEmpty(expectedFileId)) {
        if (!String.IsNullOrEmpty(liveFileId) && String.Equals(liveFileId, expectedFileId, StringComparison.Ordinal)) {
          companionFileId = liveCompanionFileId;
        } else if (expectedFileId.StartsWith("FID128:", StringComparison.Ordinal) &&
                   !String.IsNullOrEmpty(liveCompanionFileId) &&
                   String.Equals(liveCompanionFileId, expectedFileId, StringComparison.Ordinal) &&
                   !String.IsNullOrEmpty(liveFileId) &&
                   liveFileId.StartsWith("FID:", StringComparison.Ordinal)) {
          targetFileId = liveFileId;
          companionFileId = expectedFileId;
        } else {
          string byId128, byId64;
          TryDiscoverCompanionNtfsFileIdsById(workspace, expectedFileId, out byId128, out byId64);
          if (!String.IsNullOrEmpty(byId128) && !String.IsNullOrEmpty(byId64)) {
            if (String.Equals(byId64, expectedFileId, StringComparison.Ordinal)) {
              companionFileId = byId128;
            } else if (String.Equals(byId128, expectedFileId, StringComparison.Ordinal)) {
              targetFileId = byId64;
              companionFileId = byId128;
            }
          }
        }
      } else {
        companionFileId = liveCompanionFileId;
      }
      string pathHash = !String.IsNullOrEmpty(targetFileId) ? PathStateHashFromFileId(targetFileId) : LegacyPathStateHash(workspace);
      string companionHash = !String.IsNullOrEmpty(companionFileId) ? PathStateHashFromFileId(companionFileId) : null;
      bool checkCompanion = !String.IsNullOrEmpty(companionHash) &&
        !String.Equals(companionHash, pathHash, StringComparison.OrdinalIgnoreCase);
      string legacyHash = LegacyPathStateHash(workspace);
      bool checkLegacy = !String.IsNullOrEmpty(legacyHash) &&
        !String.Equals(legacyHash, pathHash, StringComparison.OrdinalIgnoreCase) &&
        (!checkCompanion || !String.Equals(legacyHash, companionHash, StringComparison.OrdinalIgnoreCase));
      SerializedPathHashes(pathHash, companionHash, legacyHash, delegate {
        string adminSharedDir = TryGetVerifiedAdminSharedGrantsDir();
        List<string> candidateDirs = CollectStateDirectories(sharedDirectory);
        SafeFileHandle liveWsByIdHandle = null;
        try {
          ByIdOpenStatus ownerByIdStatus = ByIdOpenStatus.Found;
          SecurityIdentifier workspaceOwner;
          string lookupFileId = !String.IsNullOrEmpty(expectedFileId) ? expectedFileId : targetFileId;
          bool liveMatchesTarget = !String.IsNullOrEmpty(lookupFileId) &&
            (FileIdMatchesAuthoritative(lookupFileId, liveFileId, liveCompanionFileId) ||
             TryProbeMatchesLiveFileIdentity(workspace, lookupFileId));
          if (!String.IsNullOrEmpty(lookupFileId) && !liveMatchesTarget) {
            if (OpenHandleByNtfsFileId(workspace, lookupFileId, READ_CONTROL | FILE_READ_ATTRIBUTES, out liveWsByIdHandle, out ownerByIdStatus)) {
              workspaceOwner = GetOwnerSidFromHandle(liveWsByIdHandle, lookupFileId);
            } else if (ownerByIdStatus == ByIdOpenStatus.ConfirmedDeletedOnMatchingVolume) {
              workspaceOwner = null;
            } else if (ownerByIdStatus == ByIdOpenStatus.BlockedReparse) {
              throw new IOException("Target directory for workspace File-ID " + lookupFileId + " is a reparse point; preserving recovery state");
            } else if (ownerByIdStatus == ByIdOpenStatus.UnexpectedTarget) {
              throw new IOException("File-ID lookup returned unexpected or unverified target for workspace File-ID " + lookupFileId + "; preserving recovery state");
            } else {
              throw new IOException("NTFS volume for workspace File-ID " + lookupFileId + " is currently unavailable; preserving recovery state for remount");
            }
          } else {
            workspaceOwner = TryGetPathOwnerSid(workspace);
          }
          var loadedStates = new List<SharedPathState>();
          var loadedFiles = new List<string>();
          for (int i = 0; i < candidateDirs.Count; ++i) {
            string candidateFile = SharedStateFile(candidateDirs[i], pathHash);
            SharedPathState loaded = TryLoadSharedState(candidateFile, workspaceOwner, workspace, liveWsByIdHandle);
            if (loaded != null) {
              bool identityOk = !String.IsNullOrEmpty(targetFileId)
                ? (!String.IsNullOrEmpty(loaded.FileId)
                    ? FileIdMatchesAuthoritative(loaded.FileId, targetFileId, companionFileId)
                    : String.Equals(CanonicalTargetPath(loaded.CanonicalPath), CanonicalTargetPath(workspace), StringComparison.Ordinal))
                : MatchesPathIdentity(loaded, workspace, liveFileId, liveCompanionFileId);
              if (!String.IsNullOrEmpty(loaded.CanonicalPath) && !identityOk) {
                throw new IOException("Shared sandbox state canonical path mismatch during release for " + workspace);
              }
              loaded.Holders = PruneLiveHolders(loaded.Holders, profile);
              loadedStates.Add(loaded);
              loadedFiles.Add(candidateFile);
            }
            if (checkCompanion) {
              string companionFile = SharedStateFile(candidateDirs[i], companionHash);
              SharedPathState companionLoaded = TryLoadSharedState(companionFile, workspaceOwner, workspace, liveWsByIdHandle);
              if (companionLoaded != null) {
                bool companionIdentityOk = !String.IsNullOrEmpty(companionLoaded.FileId)
                  ? FileIdMatchesAuthoritative(companionLoaded.FileId, targetFileId, companionFileId)
                  : MatchesPathIdentity(companionLoaded, workspace, targetFileId, companionFileId);
                if (!String.IsNullOrEmpty(companionLoaded.CanonicalPath) && !companionIdentityOk) {
                  throw new IOException("Shared sandbox state companion NTFS mismatch during release for " + workspace);
                }
                companionLoaded.Holders = PruneLiveHolders(companionLoaded.Holders, profile);
                loadedStates.Add(companionLoaded);
                loadedFiles.Add(companionFile);
              }
            }
            if (checkLegacy) {
              string legacyFile = SharedStateFile(candidateDirs[i], legacyHash);
              SharedPathState legacyLoaded = TryLoadSharedState(legacyFile, workspaceOwner, workspace, liveWsByIdHandle);
              if (legacyLoaded != null && MatchesLegacyPathState(legacyLoaded, workspace, targetFileId, companionFileId)) {
                legacyLoaded.Holders = PruneLiveHolders(legacyLoaded.Holders, profile);
                loadedStates.Add(legacyLoaded);
                loadedFiles.Add(legacyFile);
              }
            }
          }

          if (loadedStates.Count == 0) {
            if (legacyRestoreLabel && !String.IsNullOrEmpty(expectedFileId)) {
              RestoreMandatoryLabelPinned(workspace, legacyOriginalLabel, expectedFileId);
            } else if (legacyRestoreLabel && MatchesLiveFileIdentity(workspace, expectedFileId)) {
              RestoreMandatoryLabel(workspace, legacyOriginalLabel);
            }
            return;
          }

          SharedPathState state = CombinePathStates(canonical, loadedStates, targetFileId, companionFileId);
          EnforceCombinedLabelFileId(state, targetFileId, companionFileId);
          if (String.IsNullOrEmpty(state.FileId) && !String.IsNullOrEmpty(expectedFileId)) {
            state.FileId = expectedFileId;
          }
          // Resolve the live path for renamed workspaces whose File-ID still
          // matches state.FileId so surviving holders preserve the renamed path and
          // final 1 -> 0 release restores the label onto the live renamed directory!
          string liveRestorePath = null;
          if (!String.IsNullOrEmpty(state.FileId)) {
            if (TryProbeMatchesLiveFileIdentity(workspace, state.FileId)) {
              liveRestorePath = workspace;
            } else {
              for (int i = 0; i < loadedStates.Count; ++i) {
                string candidatePath = loadedStates[i] != null ? loadedStates[i].CanonicalPath : null;
                if (!String.IsNullOrEmpty(candidatePath) &&
                    !String.Equals(CanonicalTargetPath(candidatePath), CanonicalTargetPath(workspace), StringComparison.Ordinal) &&
                    TryProbeMatchesLiveFileIdentity(candidatePath, state.FileId)) {
                  liveRestorePath = NormalizedExactPath(candidatePath);
                  break;
                }
              }
            }
          }
          if (!String.IsNullOrEmpty(liveRestorePath)) {
            state.CanonicalPath = NormalizedExactPath(liveRestorePath);
            if (workspaceOwner == null || !String.Equals(CanonicalTargetPath(liveRestorePath), CanonicalTargetPath(workspace), StringComparison.Ordinal)) {
              SecurityIdentifier liveOwner = TryGetPathOwnerSid(liveRestorePath);
              if (liveOwner != null) workspaceOwner = liveOwner;
            }
          }
          if (state.Holders.Count == 0) {
            if (!String.IsNullOrEmpty(liveRestorePath)) {
              RestoreSharedPathOriginals(liveRestorePath, state);
            } else if (state.AppliedLowLabel && !String.IsNullOrEmpty(state.FileId)) {
              string volumeHint = !String.IsNullOrEmpty(state.CanonicalPath) ? state.CanonicalPath : workspace;
              RestoreMandatoryLabelByFileId(volumeHint, state.OriginalLabelSddl, state.FileId);
            } else if (MatchesLiveFileIdentity(workspace, state.FileId)) {
              RestoreSharedPathOriginals(workspace, state);
            }
            string cleanupPath = !String.IsNullOrEmpty(liveRestorePath) ? liveRestorePath : workspace;
            for (int i = 0; i < loadedFiles.Count; ++i) {
              string stateFile = loadedFiles[i];
              CleanupStaleSharedStateSidHints(stateFile, workspaceOwner, cleanupPath, liveWsByIdHandle);
              try { File.Delete(stateFile); }
              catch (FileNotFoundException) {}
              catch (DirectoryNotFoundException) {}
            }
          } else {
            // Combined live holders across BOTH dirs & companion/legacy records > 0:
            // consolidate into ONE SINGLE canonical primary state file (state-<fid64>.json
            // on confirmed NTFS; state-<fid128>.json on confirmed ReFS) and retire
            // any superseded stray intermediate / pathname-hash files!
            if (!String.IsNullOrEmpty(liveFileId) && String.IsNullOrEmpty(state.FileId) &&
                (String.IsNullOrEmpty(expectedFileId) || FileIdMatchesAuthoritative(expectedFileId, liveFileId, liveCompanionFileId))) {
              state.AppliedLowLabel = false;
              state.OriginalLabelSddl = "";
              state.FileId = liveFileId;
            }
            string primaryHash = !String.IsNullOrEmpty(state.FileId)
              ? Sha256Hex(state.FileId)
              : (!String.IsNullOrEmpty(liveFileId) ? Sha256Hex(liveFileId) : pathHash);
            string authoritativeFile = SharedStateFile(sharedDirectory, primaryHash);
            if (adminSharedDir != null) {
              string adminFile = SharedStateFile(adminSharedDir, primaryHash);
              string canonicalAdminFile = CanonicalTargetPath(adminFile);
              bool foundAdmin = false;
              for (int i = 0; i < loadedFiles.Count; ++i) {
                if (String.Equals(CanonicalTargetPath(loadedFiles[i]), canonicalAdminFile, StringComparison.Ordinal)) {
                  authoritativeFile = adminFile;
                  foundAdmin = true;
                  break;
                }
              }
              if (!foundAdmin && String.Equals(CanonicalTargetPath(sharedDirectory), CanonicalTargetPath(adminSharedDir), StringComparison.Ordinal)) {
                authoritativeFile = adminFile;
              }
            } else {
              string canonicalPrimaryFile = CanonicalTargetPath(authoritativeFile);
              bool hasPrimaryInLoaded = false;
              for (int i = 0; i < loadedFiles.Count; ++i) {
                if (String.Equals(CanonicalTargetPath(loadedFiles[i]), canonicalPrimaryFile, StringComparison.Ordinal)) {
                  hasPrimaryInLoaded = true;
                  break;
                }
              }
              if (!hasPrimaryInLoaded) {
                string parentDir = Path.GetDirectoryName(loadedFiles[0]);
                if (!String.IsNullOrEmpty(parentDir)) {
                  authoritativeFile = SharedStateFile(parentDir, primaryHash);
                }
              }
            }
            string saveWorkspace = !String.IsNullOrEmpty(liveRestorePath) ? liveRestorePath : workspace;
            if (liveWsByIdHandle != null && !liveWsByIdHandle.IsInvalid && String.IsNullOrEmpty(liveRestorePath)) {
              SaveSharedState(authoritativeFile, state, workspaceOwner, null, liveWsByIdHandle);
            } else {
              SaveSharedState(authoritativeFile, state, workspaceOwner, saveWorkspace);
            }
            string canonicalAuth = CanonicalTargetPath(authoritativeFile);
            for (int i = 0; i < loadedFiles.Count; ++i) {
              if (!String.Equals(CanonicalTargetPath(loadedFiles[i]), canonicalAuth, StringComparison.Ordinal)) {
                CleanupStaleSharedStateSidHints(loadedFiles[i], workspaceOwner, saveWorkspace, liveWsByIdHandle);
                try { File.Delete(loadedFiles[i]); }
                catch (FileNotFoundException) {}
                catch (DirectoryNotFoundException) {}
              }
            }
          }
        } finally {
          if (liveWsByIdHandle != null) liveWsByIdHandle.Dispose();
        }
      });
    }

    static void SweepOrphanSharedStates(string directory) {
      if (String.IsNullOrEmpty(directory)) return;
      string[] files;
      try { files = Directory.GetFiles(directory, "state-*.json"); }
      catch (DirectoryNotFoundException) { return; }
      catch (UnauthorizedAccessException) { return; }
      catch (IOException) { return; }
      foreach (var file in files) {
        string statePath = file;
        string name = Path.GetFileNameWithoutExtension(statePath);
        if (!name.StartsWith("state-")) continue;
        if (name.EndsWith(".sids", StringComparison.Ordinal)) {
          string hintsHash = name.Substring("state-".Length, name.Length - "state-".Length - ".sids".Length);
          if (IsHex64(hintsHash)) {
            TrySweepOrphanSidHintsFile(directory, statePath, hintsHash);
          }
          continue;
        }
        string pathHash = name.Substring("state-".Length);
        if (pathHash.Length != 64) continue;
        string upgradeFidHash = null;
        string upgradeCompanionHash = null;
        string upgradeLegacyHash = null;
        Serialized("Path-" + pathHash, delegate {
          SharedPathState primaryState;
          try { primaryState = TryLoadSharedState(statePath, null, null); }
          catch (UnauthorizedAccessException) { return; }
          catch (IOException) { return; }
          if (primaryState == null) return;

          bool resolvedOriginalByFileId = false;
          bool confirmedDeletedByFileId = false;
          string probeFid128 = null;
          string probeFid64 = null;
          if (!String.IsNullOrEmpty(primaryState.FileId) &&
              String.Equals(Sha256Hex(primaryState.FileId), pathHash, StringComparison.OrdinalIgnoreCase)) {
            SafeFileHandle probeHandle;
            ByIdOpenStatus probeStatus;
            try {
              if (OpenHandleByNtfsFileId(primaryState.CanonicalPath, primaryState.FileId, FILE_READ_ATTRIBUTES, out probeHandle, out probeStatus)) {
                using (probeHandle) {
                  resolvedOriginalByFileId = true;
                  TryResolveCompanionNtfsFileIdsFromHandle(probeHandle, out probeFid128, out probeFid64);
                }
              } else if (probeStatus == ByIdOpenStatus.ConfirmedDeletedOnMatchingVolume) {
                confirmedDeletedByFileId = true;
              } else {
                // ByIdOpenStatus.VolumeUnavailable, ByIdOpenStatus.BlockedReparse, or ByIdOpenStatus.UnexpectedTarget:
                // Abort sweep WITHOUT deleting the state file so recovery state is preserved.
                if (probeStatus == ByIdOpenStatus.BlockedReparse ||
                    probeStatus == ByIdOpenStatus.UnexpectedTarget ||
                    probeStatus == ByIdOpenStatus.VolumeUnavailable) {
                  return;
                }
                return;
              }
            } catch (UnauthorizedAccessException) {
              return;
            } catch (IOException) {
              return;
            }
          }

          if (resolvedOriginalByFileId) {
            string legacyCandidateHash = !String.IsNullOrEmpty(primaryState.CanonicalPath)
              ? LegacyPathStateHash(primaryState.CanonicalPath)
              : null;
            // On confirmed NTFS ONLY, retire any stray intermediate 128-bit FID128:
            // state record into its SINGLE canonical 64-bit FID: state file under
            // the multi-hash lock (ReFS has probeFid64 == null and stays strictly 128-bit!).
            if (primaryState.FileId.StartsWith("FID128:", StringComparison.Ordinal) &&
                !String.IsNullOrEmpty(probeFid64)) {
              string probe64Hash = PathStateHashFromFileId(probeFid64);
              if (!String.Equals(probe64Hash, pathHash, StringComparison.OrdinalIgnoreCase)) {
                upgradeFidHash = probe64Hash;
                upgradeCompanionHash = pathHash;
                upgradeLegacyHash = legacyCandidateHash;
                return;
              }
            }
            // Symmetrically, on confirmed NTFS ONLY, if a canonical 64-bit FID: record
            // has a stray intermediate 128-bit FID128: sibling file, consolidate and retire it!
            if (primaryState.FileId.StartsWith("FID:", StringComparison.Ordinal) &&
                !String.IsNullOrEmpty(probeFid128)) {
              string probe128Hash = PathStateHashFromFileId(probeFid128);
              if (!String.Equals(probe128Hash, pathHash, StringComparison.OrdinalIgnoreCase)) {
                List<string> dirsFor128Check = CollectStateDirectories(directory);
                for (int d = 0; d < dirsFor128Check.Count; ++d) {
                  if (SharedStateFileMayExist(SharedStateFile(dirsFor128Check[d], probe128Hash))) {
                    upgradeFidHash = pathHash;
                    upgradeCompanionHash = probe128Hash;
                    upgradeLegacyHash = legacyCandidateHash;
                    return;
                  }
                }
              }
            }
            if (!String.IsNullOrEmpty(legacyCandidateHash) &&
                !String.Equals(legacyCandidateHash, pathHash, StringComparison.OrdinalIgnoreCase)) {
              bool anyLegacySibling = false;
              List<string> dirsForLegacyCheck = CollectStateDirectories(directory);
              for (int d = 0; d < dirsForLegacyCheck.Count; ++d) {
                if (SharedStateFileMayExist(SharedStateFile(dirsForLegacyCheck[d], legacyCandidateHash))) {
                  anyLegacySibling = true;
                  break;
                }
              }
              if (anyLegacySibling) {
                try {
                  string liveOldFid = TryGetNtfsFileId(primaryState.CanonicalPath);
                  if (!String.IsNullOrEmpty(liveOldFid) &&
                      String.Equals(liveOldFid, primaryState.FileId, StringComparison.Ordinal)) {
                    upgradeFidHash = pathHash;
                    upgradeCompanionHash = !String.IsNullOrEmpty(probeFid128) &&
                      !String.Equals(PathStateHashFromFileId(probeFid128), pathHash, StringComparison.OrdinalIgnoreCase)
                      ? PathStateHashFromFileId(probeFid128)
                      : null;
                    upgradeLegacyHash = legacyCandidateHash;
                    return;
                  }
                } catch (UnauthorizedAccessException) {
                  return;
                } catch (IOException) {
                  // oldPath may have been replaced by a junction while original moved; proceed with File-ID sweep.
                }
              }
            }
          } else if (!confirmedDeletedByFileId && !String.IsNullOrEmpty(primaryState.CanonicalPath)) {
            try {
              string liveFid;
              string liveCompanionFid;
              TryGetNtfsFileIdentities(primaryState.CanonicalPath, out liveFid, out liveCompanionFid);
              if (!String.IsNullOrEmpty(liveFid)) {
                string liveFidHash = Sha256Hex(liveFid);
                string liveCompanionHash = !String.IsNullOrEmpty(liveCompanionFid) ? PathStateHashFromFileId(liveCompanionFid) : null;
                string legacyCandidateHash = LegacyPathStateHash(primaryState.CanonicalPath);
                if (!String.Equals(liveFidHash, pathHash, StringComparison.OrdinalIgnoreCase) &&
                    String.Equals(legacyCandidateHash, pathHash, StringComparison.OrdinalIgnoreCase) &&
                    (String.IsNullOrEmpty(primaryState.FileId) || FileIdMatchesAuthoritative(primaryState.FileId, liveFid, liveCompanionFid))) {
                  upgradeFidHash = liveFidHash;
                  upgradeCompanionHash = liveCompanionHash;
                  upgradeLegacyHash = pathHash;
                  return;
                }
                if (String.Equals(liveFidHash, pathHash, StringComparison.OrdinalIgnoreCase)) {
                  List<string> dirsForLegacyCheck = CollectStateDirectories(directory);
                  bool needsUpgrade = false;
                  for (int d = 0; d < dirsForLegacyCheck.Count; ++d) {
                    if (!String.IsNullOrEmpty(liveCompanionHash) &&
                        !String.Equals(liveCompanionHash, pathHash, StringComparison.OrdinalIgnoreCase) &&
                        SharedStateFileMayExist(SharedStateFile(dirsForLegacyCheck[d], liveCompanionHash))) {
                      needsUpgrade = true;
                      break;
                    }
                    if (!String.IsNullOrEmpty(legacyCandidateHash) &&
                        !String.Equals(legacyCandidateHash, pathHash, StringComparison.OrdinalIgnoreCase) &&
                        (SharedStateFileMayExist(SharedStateFile(dirsForLegacyCheck[d], legacyCandidateHash)) ||
                         File.Exists(SharedStateFile(dirsForLegacyCheck[d], legacyCandidateHash)))) {
                      needsUpgrade = true;
                      break;
                    }
                  }
                  if (needsUpgrade) {
                    upgradeFidHash = liveFidHash;
                    upgradeCompanionHash = liveCompanionHash;
                    upgradeLegacyHash = legacyCandidateHash;
                    return;
                  }
                }
              }
            } catch (UnauthorizedAccessException) {
              return;
            } catch (IOException) {
              return;
            }
          }

          string adminSharedDir = TryGetVerifiedAdminSharedGrantsDir();
          List<string> candidateDirs = CollectStateDirectories(directory);
          var loadedStates = new List<SharedPathState>();
          var loadedFiles = new List<string>();
          var beforeCounts = new List<int>();
          bool hasUnreadableSibling = false;
          string canonicalTarget = !String.IsNullOrEmpty(primaryState.CanonicalPath)
            ? NormalizedExactPath(primaryState.CanonicalPath) : "";

          for (int i = 0; i < candidateDirs.Count; ++i) {
            string candidateFile = SharedStateFile(candidateDirs[i], pathHash);
            SharedPathState st;
            if (String.Equals(CanonicalTargetPath(candidateFile), CanonicalTargetPath(statePath), StringComparison.Ordinal)) {
              st = primaryState;
            } else {
              try { st = TryLoadSharedState(candidateFile, null, null); }
              catch (UnauthorizedAccessException) { hasUnreadableSibling = true; continue; }
              catch (IOException) { hasUnreadableSibling = true; continue; }
              if (st == null) continue;
            }
            if (!String.IsNullOrEmpty(st.FileId) &&
                !String.Equals(Sha256Hex(st.FileId), pathHash, StringComparison.OrdinalIgnoreCase)) {
              continue;
            }
            if (String.IsNullOrEmpty(canonicalTarget) && !String.IsNullOrEmpty(st.CanonicalPath)) {
              canonicalTarget = NormalizedExactPath(st.CanonicalPath);
            }
            beforeCounts.Add(st.Holders.Count);
            st.Holders = PruneLiveHolders(st.Holders, null);
            loadedStates.Add(st);
            loadedFiles.Add(candidateFile);
          }

          SharedPathState combined = CombinePathStates(canonicalTarget, loadedStates);
          if (String.IsNullOrEmpty(combined.FileId) ||
              !String.Equals(Sha256Hex(combined.FileId), pathHash, StringComparison.OrdinalIgnoreCase)) {
            combined.AppliedLowLabel = false;
            combined.OriginalLabelSddl = "";
          }
          if (!hasUnreadableSibling && combined.Holders.Count == 0) {
            if (!String.IsNullOrEmpty(combined.CanonicalPath)) {
              try {
                if (MatchesPathHash(combined.CanonicalPath, combined.FileId, pathHash)) {
                  if (resolvedOriginalByFileId && !String.IsNullOrEmpty(combined.FileId)) {
                    if (combined.AppliedLowLabel) {
                      RestoreOrphanSharedPathByFileId(combined.CanonicalPath, combined, loadedFiles);
                    }
                  } else if (confirmedDeletedByFileId) {
                    // Confirmed deleted on mounted matching volume V -> skip restoration and delete stale record.
                  } else if (combined.AppliedLowLabel && !String.IsNullOrEmpty(combined.FileId)) {
                    bool restoredViaOldPath = false;
                    try {
                      if (MatchesLiveFileIdentity(combined.CanonicalPath, combined.FileId)) {
                        SecurityIdentifier targetOwner = GetPathOwnerSid(combined.CanonicalPath);
                        for (int i = 0; i < loadedFiles.Count; ++i) {
                          VerifyTrustedSharedStateFile(loadedFiles[i], targetOwner, combined.CanonicalPath);
                        }
                        RestoreSharedPathOriginals(combined.CanonicalPath, combined);
                        restoredViaOldPath = true;
                      }
                    } catch (UnauthorizedAccessException) {
                      restoredViaOldPath = false;
                    } catch (IOException) {
                      restoredViaOldPath = false;
                    }
                    if (!restoredViaOldPath) {
                      RestoreOrphanSharedPathByFileId(combined.CanonicalPath, combined, loadedFiles);
                    }
                  } else if (MatchesLiveFileIdentity(combined.CanonicalPath, combined.FileId)) {
                    SecurityIdentifier targetOwner = GetPathOwnerSid(combined.CanonicalPath);
                    for (int i = 0; i < loadedFiles.Count; ++i) {
                      VerifyTrustedSharedStateFile(loadedFiles[i], targetOwner, combined.CanonicalPath);
                    }
                    RestoreSharedPathOriginals(combined.CanonicalPath, combined);
                  }
                }
              } catch (UnauthorizedAccessException) {
                // Another account's private workspace cannot be restored by this account;
                // leave the state file intact for an authorized account to recover.
                return;
              } catch (IOException) {
                // Transient I/O error querying live File-ID or restoring label; preserve
                // the state file intact so OriginalLabelSddl is never lost.
                return;
              }
            }
            for (int i = 0; i < loadedFiles.Count; ++i) {
              try { DeleteSharedStateSidHintsDirect(loadedFiles[i]); }
              catch (UnauthorizedAccessException) {}
              catch (IOException) {}
              try { File.Delete(loadedFiles[i]); }
              catch (FileNotFoundException) {}
              catch (DirectoryNotFoundException) {}
              catch (UnauthorizedAccessException) {}
              catch (IOException) {}
            }
          } else if (combined.Holders.Count > 0) {
            SecurityIdentifier targetOwner = null;
            string saveWorkspacePath = combined.CanonicalPath;
            SafeFileHandle liveSweepWsHandle = null;
            try {
              if (!String.IsNullOrEmpty(combined.CanonicalPath)) {
                try {
                  if (resolvedOriginalByFileId && !String.IsNullOrEmpty(combined.FileId)) {
                    ByIdOpenStatus ownerStatus;
                    if (OpenHandleByNtfsFileId(combined.CanonicalPath, combined.FileId, READ_CONTROL | FILE_READ_ATTRIBUTES, out liveSweepWsHandle, out ownerStatus)) {
                      targetOwner = GetOwnerSidFromHandle(liveSweepWsHandle, combined.FileId);
                      saveWorkspacePath = null;
                    } else if (ownerStatus != ByIdOpenStatus.ConfirmedDeletedOnMatchingVolume) {
                      return;
                    } else {
                      saveWorkspacePath = null;
                    }
                  } else if (!confirmedDeletedByFileId) {
                    targetOwner = TryGetPathOwnerSid(combined.CanonicalPath);
                  } else {
                    saveWorkspacePath = null;
                  }
                }
                catch (UnauthorizedAccessException) { return; }
                catch (IOException) { return; }
              }
              bool consolidatedIntoAdmin = false;
              if (adminSharedDir != null && !hasUnreadableSibling) {
                string adminFile = SharedStateFile(adminSharedDir, pathHash);
                bool hasNonAdminFile = false;
                string canonicalAdminFile = CanonicalTargetPath(adminFile);
                for (int i = 0; i < loadedFiles.Count; ++i) {
                  if (!String.Equals(CanonicalTargetPath(loadedFiles[i]), canonicalAdminFile, StringComparison.Ordinal)) {
                    hasNonAdminFile = true;
                    break;
                  }
                }
                if (hasNonAdminFile) {
                  try {
                    SaveSharedState(adminFile, combined, targetOwner, saveWorkspacePath, liveSweepWsHandle);
                    for (int i = 0; i < loadedFiles.Count; ++i) {
                      if (!String.Equals(CanonicalTargetPath(loadedFiles[i]), canonicalAdminFile, StringComparison.Ordinal)) {
                        CleanupStaleSharedStateSidHints(loadedFiles[i], targetOwner, saveWorkspacePath, liveSweepWsHandle);
                        try { File.Delete(loadedFiles[i]); }
                        catch (FileNotFoundException) {}
                        catch (DirectoryNotFoundException) {}
                      }
                    }
                    consolidatedIntoAdmin = true;
                  } catch (UnauthorizedAccessException) {}
                  catch (IOException) {}
                }
              }
              if (!consolidatedIntoAdmin) {
                for (int i = 0; i < loadedFiles.Count; ++i) {
                  if (loadedStates[i].Holders.Count != beforeCounts[i]) {
                    try {
                      if (loadedStates[i].Holders.Count == 0 && loadedFiles.Count > 1) {
                        CleanupStaleSharedStateSidHints(loadedFiles[i], targetOwner, saveWorkspacePath, liveSweepWsHandle);
                        try { File.Delete(loadedFiles[i]); }
                        catch (FileNotFoundException) {}
                        catch (DirectoryNotFoundException) {}
                      } else {
                        SaveSharedState(loadedFiles[i], loadedStates[i], targetOwner, saveWorkspacePath, liveSweepWsHandle);
                      }
                    } catch (UnauthorizedAccessException) {}
                    catch (IOException) {}
                  }
                }
              }
            } finally {
              if (liveSweepWsHandle != null) liveSweepWsHandle.Dispose();
            }
          }
        });
        if (!String.IsNullOrEmpty(upgradeFidHash) &&
            (!String.IsNullOrEmpty(upgradeCompanionHash) || !String.IsNullOrEmpty(upgradeLegacyHash))) {
          string fidHash = upgradeFidHash;
          string companionHash = upgradeCompanionHash;
          string legacyHash = upgradeLegacyHash;
          SerializedPathHashes(fidHash, companionHash, legacyHash, delegate {
            SharedPathState legacyPrimary;
            try { legacyPrimary = TryLoadSharedState(statePath, null, null); }
            catch (UnauthorizedAccessException) { return; }
            catch (IOException) { return; }
            if (legacyPrimary == null) return;
            string canonicalTarget = !String.IsNullOrEmpty(legacyPrimary.CanonicalPath)
              ? NormalizedExactPath(legacyPrimary.CanonicalPath) : "";
            string liveFid = null;
            string liveCompanionFid = null;
            SafeFileHandle upgradeWsHandle = null;
            try {
              if (!String.IsNullOrEmpty(canonicalTarget)) {
                try { TryGetNtfsFileIdentities(canonicalTarget, out liveFid, out liveCompanionFid); }
                catch (UnauthorizedAccessException) { liveFid = null; liveCompanionFid = null; }
                catch (IOException) { liveFid = null; liveCompanionFid = null; }
              }
              if ((String.IsNullOrEmpty(liveFid) || !String.Equals(Sha256Hex(liveFid), fidHash, StringComparison.OrdinalIgnoreCase)) &&
                  !String.IsNullOrEmpty(legacyPrimary.FileId)) {
                ByIdOpenStatus upgradeStatus;
                try {
                  if (OpenHandleByNtfsFileId(canonicalTarget, legacyPrimary.FileId, READ_CONTROL | FILE_READ_ATTRIBUTES, out upgradeWsHandle, out upgradeStatus)) {
                    string resolved128, resolved64;
                    TryResolveCompanionNtfsFileIdsFromHandle(upgradeWsHandle, out resolved128, out resolved64);
                    if (!String.IsNullOrEmpty(resolved64)) {
                      liveFid = resolved64;
                      liveCompanionFid = (!String.IsNullOrEmpty(resolved128) && !String.Equals(resolved128, resolved64, StringComparison.Ordinal))
                        ? resolved128
                        : null;
                    } else {
                      ByHandleFileInformation upgradeInfo;
                      if (GetFileInformationByHandle(upgradeWsHandle, out upgradeInfo)) {
                        liveFid = TryGetFileIdentityFromHandle(upgradeWsHandle, upgradeInfo, canonicalTarget);
                        liveCompanionFid = null;
                      }
                    }
                  } else {
                    return;
                  }
                } catch (UnauthorizedAccessException) { return; }
                catch (IOException) { return; }
              }
              if (String.IsNullOrEmpty(liveFid) || !String.Equals(Sha256Hex(liveFid), fidHash, StringComparison.OrdinalIgnoreCase)) {
                return;
              }
              string adminSharedDir = TryGetVerifiedAdminSharedGrantsDir();
              List<string> candidateDirs = CollectStateDirectories(directory);
              var loadedStates = new List<SharedPathState>();
              var loadedFiles = new List<string>();
              var seenFiles = new HashSet<string>(StringComparer.Ordinal);
              bool hasUnreadableSibling = false;
              var hashEntries = new List<KeyValuePair<string, bool>>();
              hashEntries.Add(new KeyValuePair<string, bool>(fidHash, false));
              if (!String.IsNullOrEmpty(companionHash) &&
                  !String.Equals(companionHash, fidHash, StringComparison.OrdinalIgnoreCase)) {
                hashEntries.Add(new KeyValuePair<string, bool>(companionHash, false));
              }
              if (!String.IsNullOrEmpty(legacyHash) &&
                  !String.Equals(legacyHash, fidHash, StringComparison.OrdinalIgnoreCase) &&
                  (String.IsNullOrEmpty(companionHash) || !String.Equals(legacyHash, companionHash, StringComparison.OrdinalIgnoreCase))) {
                hashEntries.Add(new KeyValuePair<string, bool>(legacyHash, true));
              }
              for (int i = 0; i < candidateDirs.Count; ++i) {
                for (int k = 0; k < hashEntries.Count; ++k) {
                  string candidateFile = SharedStateFile(candidateDirs[i], hashEntries[k].Key);
                  string canonicalCandidate = CanonicalTargetPath(candidateFile);
                  if (!seenFiles.Add(canonicalCandidate)) continue;
                  SharedPathState st;
                  if (String.Equals(canonicalCandidate, CanonicalTargetPath(statePath), StringComparison.Ordinal)) {
                    st = legacyPrimary;
                  } else {
                    try { st = TryLoadSharedState(candidateFile, null, null); }
                    catch (UnauthorizedAccessException) { hasUnreadableSibling = true; continue; }
                    catch (IOException) { hasUnreadableSibling = true; continue; }
                    if (st == null) continue;
                  }
                  bool isLegacyPathRecord = hashEntries[k].Value;
                  bool stateMatches;
                  try {
                    stateMatches = !isLegacyPathRecord
                      ? MatchesPathIdentity(st, canonicalTarget, liveFid, liveCompanionFid)
                      : MatchesLegacyPathState(st, canonicalTarget, liveFid, liveCompanionFid);
                  }
                  catch (UnauthorizedAccessException) { hasUnreadableSibling = true; continue; }
                  catch (IOException) { hasUnreadableSibling = true; continue; }
                  if (!stateMatches) continue;
                  st.Holders = PruneLiveHolders(st.Holders, null);
                  loadedStates.Add(st);
                  loadedFiles.Add(candidateFile);
                }
              }
              SharedPathState combined = CombinePathStates(canonicalTarget, loadedStates, liveFid, liveCompanionFid);
              EnforceCombinedLabelFileId(combined, liveFid, liveCompanionFid);
              if (!hasUnreadableSibling && combined.Holders.Count == 0) {
                try {
                  if (combined.AppliedLowLabel && !String.IsNullOrEmpty(combined.FileId)) {
                    bool restoredViaOldPath = false;
                    try {
                      if (MatchesLiveFileIdentity(combined.CanonicalPath, combined.FileId)) {
                        SecurityIdentifier targetOwner = GetPathOwnerSid(combined.CanonicalPath);
                        for (int i = 0; i < loadedFiles.Count; ++i) {
                          VerifyTrustedSharedStateFile(loadedFiles[i], targetOwner, combined.CanonicalPath);
                        }
                        RestoreSharedPathOriginals(combined.CanonicalPath, combined);
                        restoredViaOldPath = true;
                      }
                    } catch (UnauthorizedAccessException) {
                      restoredViaOldPath = false;
                    } catch (IOException) {
                      restoredViaOldPath = false;
                    }
                    if (!restoredViaOldPath) {
                      RestoreOrphanSharedPathByFileId(combined.CanonicalPath, combined, loadedFiles);
                    }
                  } else if (MatchesLiveFileIdentity(combined.CanonicalPath, combined.FileId)) {
                    SecurityIdentifier targetOwner = GetPathOwnerSid(combined.CanonicalPath);
                    for (int i = 0; i < loadedFiles.Count; ++i) {
                      VerifyTrustedSharedStateFile(loadedFiles[i], targetOwner, combined.CanonicalPath);
                    }
                    RestoreSharedPathOriginals(combined.CanonicalPath, combined);
                  }
                } catch (UnauthorizedAccessException) {
                  return;
                } catch (IOException) {
                  return;
                }
                for (int i = 0; i < loadedFiles.Count; ++i) {
                  try { DeleteSharedStateSidHintsDirect(loadedFiles[i]); }
                  catch (UnauthorizedAccessException) {}
                  catch (IOException) {}
                  try { File.Delete(loadedFiles[i]); }
                  catch (FileNotFoundException) {}
                  catch (DirectoryNotFoundException) {}
                  catch (UnauthorizedAccessException) {}
                  catch (IOException) {}
                }
              } else if (combined.Holders.Count > 0 && !hasUnreadableSibling) {
                if (String.IsNullOrEmpty(combined.FileId) && !String.IsNullOrEmpty(liveFid)) {
                  // Never bind an unverified File-ID-less legacy integrity label onto liveFid.
                  combined.AppliedLowLabel = false;
                  combined.OriginalLabelSddl = "";
                  combined.FileId = liveFid;
                }
                SecurityIdentifier targetOwner;
                string savePath = combined.CanonicalPath;
                try {
                  if (upgradeWsHandle != null && !upgradeWsHandle.IsInvalid) {
                    targetOwner = GetOwnerSidFromHandle(upgradeWsHandle, combined.FileId);
                    savePath = null;
                  } else {
                    targetOwner = GetPathOwnerSid(combined.CanonicalPath);
                  }
                }
                catch (UnauthorizedAccessException) { return; }
                catch (IOException) { return; }
                string destDir = adminSharedDir != null ? adminSharedDir : directory;
                string destFile = SharedStateFile(destDir, fidHash);
                try {
                  SaveSharedState(destFile, combined, targetOwner, savePath, upgradeWsHandle);
                  string canonicalDest = CanonicalTargetPath(destFile);
                  for (int i = 0; i < loadedFiles.Count; ++i) {
                    if (!String.Equals(CanonicalTargetPath(loadedFiles[i]), canonicalDest, StringComparison.Ordinal)) {
                      CleanupStaleSharedStateSidHints(loadedFiles[i], targetOwner, savePath, upgradeWsHandle);
                      try { File.Delete(loadedFiles[i]); }
                      catch (FileNotFoundException) {}
                      catch (DirectoryNotFoundException) {}
                    }
                  }
                } catch (UnauthorizedAccessException) {}
                catch (IOException) {}
              }
            } finally {
              if (upgradeWsHandle != null) upgradeWsHandle.Dispose();
            }
          });
        }
      }
    }

    // Use ONE canonical Global\ mutex namespace — NEVER silently fall back to
    // Local\ when Global\ creation/open is denied, which would split holder
    // counts across sessions/accounts sharing a workspace. Fail closed instead.
    static Mutex OpenOrCreateMutex(string name, bool machineWide) {
      MutexSecurity security = null;
      if (machineWide) {
        security = new MutexSecurity();
        security.AddAccessRule(new MutexAccessRule(
          new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
          MutexRights.FullControl,
          AccessControlType.Allow));
        security.AddAccessRule(new MutexAccessRule(
          new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
          MutexRights.FullControl,
          AccessControlType.Allow));
        security.AddAccessRule(new MutexAccessRule(
          new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
          MutexRights.Synchronize | MutexRights.Modify,
          AccessControlType.Allow));
      }
      bool createdNew;
      for (int attempt = 0; attempt < 2; ++attempt) {
        try {
          return machineWide ? new Mutex(false, name, out createdNew, security) : new Mutex(false, name);
        } catch (UnauthorizedAccessException e) {
          try {
            return Mutex.OpenExisting(name, MutexRights.Synchronize | MutexRights.Modify);
          } catch (WaitHandleCannotBeOpenedException) {
            if (attempt == 0) continue;
            throw new IOException("Failed to acquire canonical Global\\ sandbox mutex " + name + "; refusing to split synchronization across namespaces", e);
          } catch (Exception openErr) {
            throw new IOException("Failed to acquire canonical Global\\ sandbox mutex " + name + "; refusing to split synchronization across namespaces: " + openErr.Message, openErr);
          }
        }
      }
      throw new IOException("Failed to acquire canonical Global\\ sandbox mutex " + name + "; refusing to split synchronization across namespaces");
    }

    // Serialize read/modify/write of DACLs and shared state, releasing the
    // mutex during the workload. Lock order is always user mutex -> path mutex.
    // Path mutexes ("Path-<sha256>") are machine-wide (NO UserSid) under ONE
    // canonical Global\ namespace so overlapping Windows accounts/sessions
    // sharing a workspace always synchronize on ONE holder-count record.
    static void Serialized(string mutexSuffix, Action operation) {
      bool isPathMutex = !String.IsNullOrEmpty(mutexSuffix) && mutexSuffix.StartsWith("Path-", StringComparison.Ordinal);
      string name = isPathMutex
        ? @"Global\UnitFlow-Grants-" + mutexSuffix
        : @"Global\UnitFlow-Grants-" + WindowsIdentity.GetCurrent().User.Value +
          (String.IsNullOrEmpty(mutexSuffix) ? "" : "-" + mutexSuffix);
      using (var mutex = OpenOrCreateMutex(name, isPathMutex)) {
        try { if (!mutex.WaitOne(15000)) throw new IOException("Sandbox grant mutex busy"); }
        catch (AbandonedMutexException) {}
        try { operation(); } finally { mutex.ReleaseMutex(); }
      }
    }
    sealed class JournalSchemaMismatchException : IOException {
      public JournalSchemaMismatchException(string message) : base(message) {}
      public JournalSchemaMismatchException(string message, Exception inner) : base(message, inner) {}
    }

    static bool ReadStrictBool(BinaryReader reader) {
      byte b = reader.ReadByte();
      if (b != 0 && b != 1) throw new JournalSchemaMismatchException("Invalid boolean byte in sandbox recovery journal");
      return b != 0;
    }

    static string ReadBoundedJournalString(BinaryReader reader, Stream stream) {
      int length = 0;
      int shift = 0;
      while (true) {
        if (shift >= 35) throw new JournalSchemaMismatchException("Invalid 7-bit string length in sandbox recovery journal");
        int b = stream.ReadByte();
        if (b < 0) throw new EndOfStreamException("Truncated string length in sandbox recovery journal");
        length |= (b & 0x7F) << shift;
        if ((b & 0x80) == 0) break;
        shift += 7;
      }
      long remaining = stream.Length - stream.Position;
      if (length < 0 || length > MAX_SHARED_STATE_BYTES || length > remaining) {
        throw new JournalSchemaMismatchException("String length exceeds remaining sandbox recovery journal bytes");
      }
      if (length == 0) return "";
      byte[] bytes = reader.ReadBytes(length);
      if (bytes.Length != length) throw new EndOfStreamException("Truncated string body in sandbox recovery journal");
      return Encoding.UTF8.GetString(bytes);
    }

    static bool IsValidOptionalJournalFileId(string value) {
      if (String.IsNullOrEmpty(value)) return true;
      return value.StartsWith("FID:", StringComparison.Ordinal) ||
             value.StartsWith("FID128:", StringComparison.Ordinal);
    }

    static void Undo(string directory, string journalPath, FileStream journal) {
      string id, workspace, originalLabel = "", expectedWorkspaceFileId = "";
      SecurityIdentifier sid;
      bool app, readOnly, restoreLabel = false, skipWorkspaceAcl = false;
      string[] deniedPaths;
      var extraReadPaths = new List<string>();
      var nullDaclPaths = new HashSet<string>(StringComparer.Ordinal);
      bool hasNullDaclFileIds = false;
      var nullDaclFileIds = new HashSet<string>(StringComparer.Ordinal);
      string[] deniedFileIds = new string[0];
      string[] extraReadFileIds = new string[0];
      try {
        journal.Position = 0;
        using (var reader = new BinaryReader(journal, Encoding.UTF8, true)) {
          id = ReadBoundedJournalString(reader, journal);
          if (String.IsNullOrEmpty(id) || !id.StartsWith("UnitFlow.", StringComparison.Ordinal)) {
            throw new JournalSchemaMismatchException("Invalid sandbox recovery journal profile id");
          }
          sid = new SecurityIdentifier(ReadBoundedJournalString(reader, journal));
          app = ReadStrictBool(reader);
          workspace = ReadBoundedJournalString(reader, journal);
          if (String.IsNullOrEmpty(workspace)) {
            throw new JournalSchemaMismatchException("Empty workspace in sandbox recovery journal");
          }
          readOnly = ReadStrictBool(reader);
          int count = reader.ReadInt32();
          if (count < 0 || count > MaxJournalPathListCount) throw new JournalSchemaMismatchException("Invalid sandbox recovery journal");
          deniedPaths = new string[count];
          for (int i=0; i<count; ++i) deniedPaths[i] = ReadBoundedJournalString(reader, journal);
          // Older journals end immediately after the denied paths or readPaths.
          // Newer journals append an empty-string sentinel followed by label,
          // NULL-DACL / skipped-workspace-ACL, workspace File-ID, optional
          // per-path File-IDs for denied and extra-read directories, optional
          // File-ID-keyed NULL-DACL flags (preventing case-sensitive NTFS collisions),
          // and optional legacy WorkspaceLabelReleased boolean slot.
          while (journal.Position < journal.Length) {
            string entry = ReadBoundedJournalString(reader, journal);
            if (entry.Length == 0) {
              restoreLabel = ReadStrictBool(reader);
              originalLabel = ReadBoundedJournalString(reader, journal);
              if (journal.Position < journal.Length) {
                skipWorkspaceAcl = ReadStrictBool(reader);
                int nullCount = reader.ReadInt32();
                if (nullCount < 0 || nullCount > MaxJournalNullDaclCount) throw new JournalSchemaMismatchException("Invalid sandbox recovery journal");
                for (int i = 0; i < nullCount; ++i) {
                  nullDaclPaths.Add(CanonicalTargetPath(ReadBoundedJournalString(reader, journal)));
                }
                if (journal.Position < journal.Length) {
                  expectedWorkspaceFileId = ReadBoundedJournalString(reader, journal);
                  if (!IsValidOptionalJournalFileId(expectedWorkspaceFileId)) {
                    throw new JournalSchemaMismatchException("Invalid workspace File-ID in sandbox recovery journal");
                  }
                  if (journal.Position < journal.Length) {
                    int deniedFidCount = reader.ReadInt32();
                    if (deniedFidCount < 0 || deniedFidCount > MaxJournalPathListCount || deniedFidCount != deniedPaths.Length) {
                      throw new JournalSchemaMismatchException("Invalid sandbox recovery journal");
                    }
                    deniedFileIds = new string[deniedFidCount];
                    for (int i = 0; i < deniedFidCount; ++i) {
                      deniedFileIds[i] = ReadBoundedJournalString(reader, journal);
                      if (!IsValidOptionalJournalFileId(deniedFileIds[i])) {
                        throw new JournalSchemaMismatchException("Invalid denied File-ID in sandbox recovery journal");
                      }
                    }
                  }
                  if (journal.Position < journal.Length) {
                    int readFidCount = reader.ReadInt32();
                    if (readFidCount < 0 || readFidCount > MaxJournalPathListCount || readFidCount != extraReadPaths.Count) {
                      throw new JournalSchemaMismatchException("Invalid sandbox recovery journal");
                    }
                    extraReadFileIds = new string[readFidCount];
                    for (int i = 0; i < readFidCount; ++i) {
                      extraReadFileIds[i] = ReadBoundedJournalString(reader, journal);
                      if (!IsValidOptionalJournalFileId(extraReadFileIds[i])) {
                        throw new JournalSchemaMismatchException("Invalid read File-ID in sandbox recovery journal");
                      }
                    }
                  }
                  if (journal.Position < journal.Length) {
                    int nullFidCount = reader.ReadInt32();
                    if (nullFidCount < 0 || nullFidCount > MaxJournalNullDaclCount) throw new JournalSchemaMismatchException("Invalid sandbox recovery journal");
                    hasNullDaclFileIds = true;
                    for (int i = 0; i < nullFidCount; ++i) {
                      string nullFid = ReadBoundedJournalString(reader, journal);
                      if (String.IsNullOrEmpty(nullFid) || !IsValidOptionalJournalFileId(nullFid)) {
                        throw new JournalSchemaMismatchException("Invalid NULL-DACL File-ID in sandbox recovery journal");
                      }
                      nullDaclFileIds.Add(nullFid);
                    }
                  }
                  if (journal.Position < journal.Length) {
                    ReadStrictBool(reader); // Consume legacy WorkspaceLabelReleased field if present; live-label guard governs idempotency.
                  }
                  if (journal.Position != journal.Length) {
                    throw new JournalSchemaMismatchException("Unexpected trailing bytes in sandbox recovery journal");
                  }
                }
              }
              break;
            }
            if (extraReadPaths.Count >= MaxJournalPathListCount) throw new JournalSchemaMismatchException("Invalid sandbox recovery journal");
            extraReadPaths.Add(entry);
          }
        }
      } catch (EndOfStreamException e) {
        throw new JournalSchemaMismatchException("Truncated or foreign-schema sandbox recovery journal", e);
      } catch (FormatException e) {
        throw new JournalSchemaMismatchException("Malformed or foreign-schema sandbox recovery journal", e);
      } catch (ArgumentException e) {
        throw new JournalSchemaMismatchException("Invalid SID or path in sandbox recovery journal", e);
      } finally {
        if (journal != null) journal.Dispose();
      }
      // Phase 1: Perform secondary (denied / extra-read) and workspace ACE
      // removals BEFORE calling ReleasePathState, and DO NOT call
      // ReleasePathState in finally if any ACE removal threw!
      Exception failure = null;
      for (int i = 0; i < deniedPaths.Length; ++i) {
        string path = deniedPaths[i];
        string expectedDeniedFid = (i < deniedFileIds.Length && !String.IsNullOrEmpty(deniedFileIds[i])) ? deniedFileIds[i] : null;
        try {
          bool deniedWasNullDacl =
            (hasNullDaclFileIds
              ? (!String.IsNullOrEmpty(expectedDeniedFid) && nullDaclFileIds.Contains(expectedDeniedFid))
              : nullDaclPaths.Contains(CanonicalTargetPath(path))) ||
            (!String.IsNullOrEmpty(expectedDeniedFid) && IsSharedStateNullDacl(directory, path, expectedDeniedFid));
          ChangeRule(path, sid, FileSystemRights.FullControl, AccessControlType.Deny, false, deniedWasNullDacl, expectedDeniedFid);
        } catch (Exception e) { if (failure == null) failure = e; }
      }
      for (int i = 0; i < extraReadPaths.Count; ++i) {
        string path = extraReadPaths[i];
        string expectedReadFid = (i < extraReadFileIds.Length && !String.IsNullOrEmpty(extraReadFileIds[i])) ? extraReadFileIds[i] : null;
        try {
          bool extraReadWasNullDacl =
            (hasNullDaclFileIds
              ? (!String.IsNullOrEmpty(expectedReadFid) && nullDaclFileIds.Contains(expectedReadFid))
              : nullDaclPaths.Contains(CanonicalTargetPath(path))) ||
            (!String.IsNullOrEmpty(expectedReadFid) && IsSharedStateNullDacl(directory, path, expectedReadFid));
          ChangeRule(path, sid, FileSystemRights.ReadAndExecute, AccessControlType.Allow, false, extraReadWasNullDacl, expectedReadFid);
        } catch (Exception e) { if (failure == null) failure = e; }
      }
      if (!skipWorkspaceAcl) {
        try {
          bool workspaceWasNullDacl =
            (hasNullDaclFileIds
              ? (!String.IsNullOrEmpty(expectedWorkspaceFileId) && nullDaclFileIds.Contains(expectedWorkspaceFileId))
              : nullDaclPaths.Contains(CanonicalTargetPath(workspace))) ||
            IsSharedStateNullDacl(directory, workspace, expectedWorkspaceFileId);
          if (!String.IsNullOrEmpty(expectedWorkspaceFileId)) {
            ChangeRule(workspace, sid, readOnly ? FileSystemRights.ReadAndExecute : FileSystemRights.Modify, AccessControlType.Allow, false, workspaceWasNullDacl, expectedWorkspaceFileId);
          } else {
            ChangeRule(workspace, sid, readOnly ? FileSystemRights.ReadAndExecute : FileSystemRights.Modify, AccessControlType.Allow, false, workspaceWasNullDacl);
          }
        } catch (Exception e) { if (failure == null) failure = e; }
      }
      if (failure != null) throw failure;
      if (app) {
        string protectUserDir = !String.IsNullOrEmpty(journalPath) ? Path.GetDirectoryName(journalPath) : UserJournalDirectory(UserGrantsDirectory());
        ReleasePrivateRootProtections(directory, protectUserDir, id);
      }

      // Phase 2 (DSH R16 #6 P1): DO NOT mutate the .acl journal to suppress the
      // no-shared-state fallback restore before ReleasePathState runs! Keep
      // OriginalLabel intact in the .acl journal until File.Delete(journal) runs
      // after ReleasePathState succeeds; RestoreMandatoryLabelOnHandle's pinned-
      // handle live-label guard skips SetSecurityInfo whenever the live label is
      // already != Low (preventing double-restore after admin label changes while
      // guaranteeing an interrupted no-shared-state fallback always restores once!).
      var releasedSecondaryIds = new HashSet<string>(StringComparer.Ordinal);
      if (!String.IsNullOrEmpty(expectedWorkspaceFileId)) {
        releasedSecondaryIds.Add(expectedWorkspaceFileId);
      }
      for (int i = 0; i < deniedPaths.Length; ++i) {
        string expectedDeniedFid = (i < deniedFileIds.Length && !String.IsNullOrEmpty(deniedFileIds[i])) ? deniedFileIds[i] : null;
        if (!String.IsNullOrEmpty(expectedDeniedFid) && releasedSecondaryIds.Add(expectedDeniedFid)) {
          ReleasePathState(directory, deniedPaths[i], id, false, "", expectedDeniedFid);
        }
      }
      for (int i = 0; i < extraReadPaths.Count; ++i) {
        string expectedReadFid = (i < extraReadFileIds.Length && !String.IsNullOrEmpty(extraReadFileIds[i])) ? extraReadFileIds[i] : null;
        if (!String.IsNullOrEmpty(expectedReadFid) && releasedSecondaryIds.Add(expectedReadFid)) {
          ReleasePathState(directory, extraReadPaths[i], id, false, "", expectedReadFid);
        }
      }
      ReleasePathState(directory, workspace, id, restoreLabel, originalLabel, expectedWorkspaceFileId);
      if (app) {
        int hr = DeleteAppContainerProfile(id);
        if (hr != unchecked((int)0x80070002) && hr != unchecked((int)0x80070490)) Marshal.ThrowExceptionForHR(hr);
      }
    }
    // Pure read-only schema classifier executed BEFORE Undo begins when scanning
    // shared legacy root %LOCALAPPDATA%\UnitFlow\grants\<SID>\*.acl. Requires
    // affirmative DSH ownership: complete DSH binary layout including the
    // unambiguous DSH nullDaclFileIds trailer (with valid optional File-IDs and
    // optional WorkspaceLabelReleased boolean) at EXACT EOF. Foreign Pi/OpenCode
    // journals AND ambiguous older shared-prefix root records return false and
    // are preserved untouched without starting Undo or touching any ACL/state.
    static bool IsAffirmativelyOwnedDshJournal(FileStream journal) {
      if (journal == null) return false;
      try {
        journal.Position = 0;
        using (var reader = new BinaryReader(journal, Encoding.UTF8, true)) {
          string id = ReadBoundedJournalString(reader, journal);
          if (String.IsNullOrEmpty(id) || !id.StartsWith("UnitFlow.", StringComparison.Ordinal)) return false;
          string sidText = ReadBoundedJournalString(reader, journal);
          if (String.IsNullOrEmpty(sidText)) return false;
          var parsedSid = new SecurityIdentifier(sidText);
          if (parsedSid == null) return false;
          ReadStrictBool(reader); // app
          string workspace = ReadBoundedJournalString(reader, journal);
          if (String.IsNullOrEmpty(workspace)) return false;
          ReadStrictBool(reader); // readOnly
          int deniedCount = reader.ReadInt32();
          if (deniedCount < 0 || deniedCount > MaxJournalPathListCount) return false;
          for (int i = 0; i < deniedCount; ++i) {
            ReadBoundedJournalString(reader, journal);
          }
          int extraReadCount = 0;
          bool foundSentinel = false;
          while (journal.Position < journal.Length) {
            string entry = ReadBoundedJournalString(reader, journal);
            if (entry.Length == 0) {
              foundSentinel = true;
              break;
            }
            if (extraReadCount >= MaxJournalPathListCount) return false;
            extraReadCount++;
          }
          if (!foundSentinel) return false;
          ReadStrictBool(reader); // restoreLabel
          ReadBoundedJournalString(reader, journal); // originalLabel
          if (journal.Position >= journal.Length) return false;
          ReadStrictBool(reader); // skipWorkspaceAcl
          int nullCount = reader.ReadInt32();
          if (nullCount < 0 || nullCount > MaxJournalNullDaclCount) return false;
          for (int i = 0; i < nullCount; ++i) {
            ReadBoundedJournalString(reader, journal);
          }
          if (journal.Position >= journal.Length) return false;
          string wsFid = ReadBoundedJournalString(reader, journal);
          if (!IsValidOptionalJournalFileId(wsFid)) return false;
          if (journal.Position >= journal.Length) return false;
          int deniedFidCount = reader.ReadInt32();
          if (deniedFidCount < 0 || deniedFidCount > MaxJournalPathListCount || deniedFidCount != deniedCount) return false;
          for (int i = 0; i < deniedFidCount; ++i) {
            if (!IsValidOptionalJournalFileId(ReadBoundedJournalString(reader, journal))) return false;
          }
          if (journal.Position >= journal.Length) return false;
          int readFidCount = reader.ReadInt32();
          if (readFidCount < 0 || readFidCount > MaxJournalPathListCount || readFidCount != extraReadCount) return false;
          for (int i = 0; i < readFidCount; ++i) {
            if (!IsValidOptionalJournalFileId(ReadBoundedJournalString(reader, journal))) return false;
          }
          // Affirmative DSH ownership requires the unambiguous DSH nullDaclFileIds trailer!
          if (journal.Position >= journal.Length) return false;
          int nullFidCount = reader.ReadInt32();
          if (nullFidCount < 0 || nullFidCount > MaxJournalNullDaclCount) return false;
          for (int i = 0; i < nullFidCount; ++i) {
            string nullFid = ReadBoundedJournalString(reader, journal);
            if (String.IsNullOrEmpty(nullFid) || !IsValidOptionalJournalFileId(nullFid)) return false;
          }
          if (journal.Position < journal.Length) {
            ReadStrictBool(reader); // legacy WorkspaceLabelReleased
          }
          return journal.Position == journal.Length;
        }
      } catch (JournalSchemaMismatchException) {
        return false;
      } catch (EndOfStreamException) {
        return false;
      } catch (FormatException) {
        return false;
      } catch (ArgumentException) {
        return false;
      } finally {
        try { journal.Position = 0; } catch {}
      }
    }

    static void SweepStaleJournals(string journalDir, string sharedDirectory) {
      SweepStaleJournals(journalDir, sharedDirectory, false);
    }
    static void SweepStaleJournals(string journalDir, string sharedDirectory, bool tolerateForeignSchema) {
      if (String.IsNullOrEmpty(journalDir) || !Directory.Exists(journalDir)) return;
      foreach (var file in Directory.GetFiles(journalDir, "*.acl")) {
        FileStream stale;
        try { stale = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.None); }
        catch (IOException e) { if ((e.HResult & 65535) == 32) continue; throw; }
        if (tolerateForeignSchema) {
          // Strict read-only affirmative DSH schema classification BEFORE Undo begins:
          // never catch schema exceptions around ACL mutations, and preserve foreign
          // (Pi/OpenCode) or ambiguous shared-prefix root journals byte-for-byte!
          bool ownedByDsh;
          try {
            ownedByDsh = IsAffirmativelyOwnedDshJournal(stale);
          } catch {
            stale.Dispose();
            throw;
          }
          if (!ownedByDsh) {
            stale.Dispose();
            continue;
          }
        }
        Undo(sharedDirectory, file, stale);
        File.Delete(file);
      }
      // Run orphan .protect sweep strictly inside DSH-owned directories (grants\<SID>\dsh
      // and legacy .unitflow-windows-grants), NEVER on shared root grants\<SID>\ where
      // sibling adapters may own UFPL2 .protect files! (Migrating an affirmatively-owned
      // legacy root DSH .acl above still releases its own paired <SID>\<profile>.protect.)
      if (!tolerateForeignSchema) {
        SweepOrphanPrivateProtections(journalDir, sharedDirectory);
      }
    }

    sealed class PrivateProtectionState {
      public string FileId;
      public string CanonicalPath;
      public bool OriginallyProtected;
      public bool AppliedByLauncher;
      public List<byte[]> CopiedAces = new List<byte[]>();
      public List<string> Holders = new List<string>();
    }

    sealed class PrivateProtectionEntry {
      public string Path;
      public string FileId;
    }

    static uint ProtectGetAclAceCount(IntPtr acl) {
      if (acl == IntPtr.Zero) return 0;
      AclSizeInfo info;
      if (!GetAclInformation(acl, out info, (uint)Marshal.SizeOf(typeof(AclSizeInfo)), AclSizeInformation)) {
        int e = Marshal.GetLastWin32Error();
        throw new IOException("Failed to inspect ACL size information: " + new Win32Exception(e).Message, new Win32Exception(e));
      }
      return info.AceCount;
    }

    static string CanonicalProtectFileId(string fileId) {
      if (String.IsNullOrEmpty(fileId)) return "";
      string trimmed = fileId.Trim();
      if (trimmed.StartsWith("FID128:", StringComparison.OrdinalIgnoreCase)) {
        string[] parts = trimmed.Substring(7).Split(':');
        if (parts.Length == 2) {
          return "FID128:" + parts[0].ToLowerInvariant() + ":" + parts[1].ToLowerInvariant();
        }
        if (parts.Length == 3) {
          ulong hi, lo;
          if (UInt64.TryParse(parts[1], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out hi) &&
              UInt64.TryParse(parts[2], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out lo)) {
            byte[] loBytes = BitConverter.GetBytes(lo);
            byte[] hiBytes = BitConverter.GetBytes(hi);
            var sb = new StringBuilder(7 + parts[0].Length + 1 + 32);
            sb.Append("FID128:").Append(parts[0].ToLowerInvariant()).Append(':');
            for (int i = 0; i < loBytes.Length; ++i) sb.Append(loBytes[i].ToString("x2", CultureInfo.InvariantCulture));
            for (int i = 0; i < hiBytes.Length; ++i) sb.Append(hiBytes[i].ToString("x2", CultureInfo.InvariantCulture));
            return sb.ToString();
          }
          return "FID128:" + parts[0].ToLowerInvariant() + ":" + (parts[1] + parts[2]).ToLowerInvariant();
        }
        return "FID128:" + trimmed.Substring(7).ToLowerInvariant();
      }
      if (trimmed.StartsWith("FID:", StringComparison.OrdinalIgnoreCase)) {
        return "FID:" + trimmed.Substring(4).ToLowerInvariant();
      }
      string[] decParts = trimmed.Split(':');
      if (decParts.Length == 3) {
        uint vol, hi, lo;
        if (UInt32.TryParse(decParts[0], NumberStyles.None, CultureInfo.InvariantCulture, out vol) &&
            UInt32.TryParse(decParts[1], NumberStyles.None, CultureInfo.InvariantCulture, out hi) &&
            UInt32.TryParse(decParts[2], NumberStyles.None, CultureInfo.InvariantCulture, out lo)) {
          return String.Format(CultureInfo.InvariantCulture, "FID:{0:x8}:{1:x8}:{2:x8}", vol, hi, lo);
        }
      }
      return trimmed.ToLowerInvariant();
    }

    static string CanonicalProtectStateHash(string fileId) {
      return Sha256Hex("UFPR1:" + CanonicalProtectFileId(fileId));
    }

    static bool ReadDescriptorProtectedFailClosed(IntPtr sd, string targetPath) {
      ushort ctrl;
      uint rev;
      if (!GetSecurityDescriptorControl(sd, out ctrl, out rev)) {
        int e = Marshal.GetLastWin32Error();
        throw new IOException("Failed to inspect security descriptor control on " + targetPath + ": " + new Win32Exception(e).Message, new Win32Exception(e));
      }
      return (ctrl & SE_DACL_PROTECTED) != 0;
    }

    static List<byte[]> SnapshotAllRawAcesFailClosed(IntPtr acl, string targetPath) {
      var list = new List<byte[]>();
      if (acl == IntPtr.Zero) return list;
      uint count = ProtectGetAclAceCount(acl);
      for (uint i = 0; i < count; ++i) {
        IntPtr acePtr;
        if (!GetAce(acl, i, out acePtr)) {
          int e = Marshal.GetLastWin32Error();
          throw new IOException("Failed to read ACE during private protection on " + targetPath + ": " + new Win32Exception(e).Message, new Win32Exception(e));
        }
        AceHeader hdr = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
        if (hdr.AceSize < 4) throw new IOException("Malformed ACE header during private protection on " + targetPath);
        byte[] raw = new byte[hdr.AceSize];
        Marshal.Copy(acePtr, raw, 0, hdr.AceSize);
        list.Add(raw);
      }
      return list;
    }

    static bool RawAceListsEqualExact(List<byte[]> a, List<byte[]> b) {
      if (a.Count != b.Count) return false;
      for (int i = 0; i < a.Count; ++i) {
        if (!AceBytesEqual(a[i], b[i])) return false;
      }
      return true;
    }

    static bool IsStrictlyUnderRoot(string root, string candidate) {
      if (String.IsNullOrEmpty(root) || String.IsNullOrEmpty(candidate)) return false;
      if (!IsSameOrDescendant(root, candidate)) return false;
      return !String.Equals(CanonicalTargetPath(root), CanonicalTargetPath(candidate), StringComparison.Ordinal);
    }

    static bool IsBeneathAnyGrantedRoot(string candidate, string workspace, string[] readPaths) {
      if (IsStrictlyUnderRoot(workspace, candidate)) return true;
      if (readPaths != null) {
        for (int i = 0; i < readPaths.Length; ++i) {
          if (IsStrictlyUnderRoot(readPaths[i], candidate)) return true;
        }
      }
      return false;
    }

    static bool IsTopLevelPrivateBeneathGrantedRoot(string candidate, string[] effectiveDenied, string workspace, string[] readPaths) {
      if (!IsBeneathAnyGrantedRoot(candidate, workspace, readPaths)) return false;
      if (effectiveDenied != null) {
        for (int i = 0; i < effectiveDenied.Length; ++i) {
          string other = effectiveDenied[i];
          if (String.IsNullOrEmpty(other)) continue;
          if (IsStrictlyUnderRoot(other, candidate) && Directory.Exists(other)) {
            return false;
          }
        }
      }
      return true;
    }

    static IntPtr BuildAclFromRawAces(List<byte[]> aces) {
      uint total = 8u;
      if (aces != null) {
        for (int i = 0; i < aces.Count; ++i) {
          total = checked(total + (uint)aces[i].Length);
        }
      }
      total = (total + 3u) & ~3u;
      IntPtr acl = Marshal.AllocHGlobal(checked((int)total));
      if (!InitializeAcl(acl, total, ACL_REVISION)) {
        int e = Marshal.GetLastWin32Error();
        Marshal.FreeHGlobal(acl);
        throw new IOException("InitializeAcl failed: " + new Win32Exception(e).Message, new Win32Exception(e));
      }
      if (aces != null) {
        for (int i = 0; i < aces.Count; ++i) {
          byte[] raw = aces[i];
          GCHandle pin = GCHandle.Alloc(raw, GCHandleType.Pinned);
          try {
            if (!AddAce(acl, ACL_REVISION, 0xFFFFFFFFu, pin.AddrOfPinnedObject(), (uint)raw.Length)) {
              int e = Marshal.GetLastWin32Error();
              Marshal.FreeHGlobal(acl);
              throw new IOException("AddAce failed: " + new Win32Exception(e).Message, new Win32Exception(e));
            }
          } finally {
            pin.Free();
          }
        }
      }
      return acl;
    }

    static List<SecurityIdentifier> BuildForbiddenAppContainerSids(SecurityIdentifier principal) {
      var list = new List<SecurityIdentifier>();
      if (principal != null) list.Add(principal);
      list.Add(new SecurityIdentifier("S-1-15-2-1"));
      list.Add(new SecurityIdentifier("S-1-15-2-2"));
      list.Add(WorkspaceCapability("registryRead"));
      list.Add(WorkspaceCapability("lpacInstrumentation"));
      return list;
    }

    static bool RawAceMatchesAnySid(byte[] raw, List<SecurityIdentifier> sids) {
      if (raw == null || raw.Length < 16 || sids == null || sids.Count == 0) return false;
      GCHandle pin = GCHandle.Alloc(raw, GCHandleType.Pinned);
      try {
        IntPtr aceSid = IntPtr.Add(pin.AddrOfPinnedObject(), 8);
        if (!IsValidSid(aceSid)) return false;
        SecurityIdentifier found = new SecurityIdentifier(aceSid);
        for (int i = 0; i < sids.Count; ++i) {
          if (sids[i] != null && sids[i].Equals(found)) return true;
        }
        return false;
      } finally {
        pin.Free();
      }
    }

    static bool DaclAllowsAnyAppContainerSid(IntPtr dacl, List<SecurityIdentifier> forbidden, string targetPath) {
      if (dacl == IntPtr.Zero) return true;
      List<byte[]> aces = SnapshotAllRawAcesFailClosed(dacl, targetPath);
      for (int i = 0; i < aces.Count; ++i) {
        byte[] raw = aces[i];
        if ((raw[1] & INHERIT_ONLY_ACE) != 0) continue;
        if (raw[0] != ACCESS_ALLOWED_ACE_TYPE) continue;
        if (RawAceMatchesAnySid(raw, forbidden)) return true;
      }
      return false;
    }

    static void AssertNotReparseIfPresent(string targetPath, string label) {
      try {
        FileAttributes attrs = File.GetAttributes(targetPath);
        if ((attrs & FileAttributes.ReparsePoint) != 0) {
          throw new IOException("Reparse point in " + label + ": " + targetPath);
        }
      } catch (FileNotFoundException) {
      } catch (DirectoryNotFoundException) {
      }
    }

    static void DeleteProtectFileStrict(string path) {
      try {
        File.Delete(path);
      } catch (FileNotFoundException) {
      } catch (DirectoryNotFoundException) {
      }
    }

    static void WriteAtomicProtectBinary(string targetPath, Action<BinaryWriter> writeBody) {
      AssertNotReparseIfPresent(targetPath, "private protection state file");
      string dir = Path.GetDirectoryName(targetPath);
      if (!String.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
      string pending = targetPath + ".pending." + Guid.NewGuid().ToString("N");
      bool moved = false;
      try {
        using (var stream = new FileStream(pending, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        using (var writer = new BinaryWriter(stream, Encoding.UTF8)) {
          writeBody(writer);
          writer.Flush();
          stream.Flush(true);
        }
        if (!MoveFileExW(pending, targetPath, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
          int e = Marshal.GetLastWin32Error();
          throw new IOException("Failed to publish private protection state file: " + new Win32Exception(e).Message, new Win32Exception(e));
        }
        moved = true;
      } finally {
        if (!moved) {
          try { DeleteProtectFileStrict(pending); } catch {}
        }
      }
    }

    static string ProtectStatePath(string sharedDirectory, string fileId) {
      return Path.Combine(sharedDirectory, "lpac-protect-" + CanonicalProtectStateHash(fileId) + ".bin");
    }

    static string ProtectLedgerPath(string userDirectory, string profile) {
      return Path.Combine(userDirectory, profile + ".protect");
    }

    static void SavePrivateProtectionState(string statePath, PrivateProtectionState state) {
      WriteAtomicProtectBinary(statePath, delegate(BinaryWriter w) {
        w.Write("UFPR2");
        w.Write(2);
        w.Write(CanonicalProtectFileId(state.FileId));
        w.Write(state.CanonicalPath != null ? state.CanonicalPath : "");
        w.Write(state.OriginallyProtected);
        w.Write(state.AppliedByLauncher);
        w.Write(state.CopiedAces.Count);
        for (int i = 0; i < state.CopiedAces.Count; ++i) {
          w.Write(state.CopiedAces[i].Length);
          w.Write(state.CopiedAces[i]);
        }
        w.Write(state.Holders.Count);
        for (int i = 0; i < state.Holders.Count; ++i) {
          w.Write(state.Holders[i]);
        }
      });
    }

    static PrivateProtectionState LoadPrivateProtectionState(string statePath, string expectedFileId) {
      // Never gate behind File.Exists (which silently swallows EACCES/I/O failures as false).
      // Open directly via FileStream so ONLY confirmed FileNotFoundException returns null!
      FileStream stream;
      try {
        FileAttributes attrs = File.GetAttributes(statePath);
        if ((attrs & FileAttributes.ReparsePoint) != 0) {
          throw new IOException("Reparse point in private protection state file: " + statePath);
        }
        stream = new FileStream(statePath, FileMode.Open, FileAccess.Read, FileShare.Read);
      } catch (FileNotFoundException) {
        return null;
      }
      using (stream)
      using (var r = new BinaryReader(stream, Encoding.UTF8)) {
        string magic = r.ReadString();
        int ver = r.ReadInt32();
        if (!((magic == "UFPR2" && ver == 2) || (magic == "UFPR1" && ver == 1))) {
          throw new IOException("Corrupt private protection state file");
        }
        var state = new PrivateProtectionState();
        state.FileId = CanonicalProtectFileId(r.ReadString());
        if (!String.IsNullOrEmpty(expectedFileId) &&
            !String.Equals(state.FileId, CanonicalProtectFileId(expectedFileId), StringComparison.Ordinal)) {
          throw new IOException("File-ID mismatch in private protection state file");
        }
        state.CanonicalPath = r.ReadString();
        state.OriginallyProtected = r.ReadBoolean();
        state.AppliedByLauncher = ver >= 2 ? r.ReadBoolean() : !state.OriginallyProtected;
        int aceCount = r.ReadInt32();
        if (aceCount < 0 || aceCount > 4096) throw new IOException("Invalid ACE count in private protection state");
        for (int i = 0; i < aceCount; ++i) {
          int len = r.ReadInt32();
          if (len < 4 || len > 65536) throw new IOException("Invalid ACE length in private protection state");
          byte[] raw = r.ReadBytes(len);
          if (raw.Length != len) throw new EndOfStreamException("Truncated ACE in private protection state");
          state.CopiedAces.Add(raw);
        }
        int holderCount = r.ReadInt32();
        if (holderCount < 0 || holderCount > 4096) throw new IOException("Invalid holder count in private protection state");
        for (int i = 0; i < holderCount; ++i) {
          state.Holders.Add(r.ReadString());
        }
        return state;
      }
    }

    static void SavePrivateProtectionLedger(string ledgerPath, string profile, string stateDirectory, List<PrivateProtectionEntry> entries) {
      if (String.IsNullOrEmpty(stateDirectory)) {
        throw new IOException("Cannot persist private protection ledger without a state directory");
      }
      WriteAtomicProtectBinary(ledgerPath, delegate(BinaryWriter w) {
        w.Write("UFPL2");
        w.Write(2);
        w.Write(profile);
        w.Write(stateDirectory);
        w.Write(entries.Count);
        for (int i = 0; i < entries.Count; ++i) {
          w.Write(entries[i].Path);
          w.Write(entries[i].FileId);
        }
      });
    }

    static List<PrivateProtectionEntry> LoadPrivateProtectionLedger(string ledgerPath, out string ledgerProfile, out string ledgerStateDir) {
      ledgerProfile = null;
      ledgerStateDir = "";
      FileStream stream;
      try {
        FileAttributes attrs = File.GetAttributes(ledgerPath);
        if ((attrs & FileAttributes.ReparsePoint) != 0) {
          throw new IOException("Reparse point in private protection ledger: " + ledgerPath);
        }
        stream = new FileStream(ledgerPath, FileMode.Open, FileAccess.Read, FileShare.Read);
      } catch (FileNotFoundException) {
        return null;
      } catch (DirectoryNotFoundException) {
        return null;
      }
      using (stream)
      using (var r = new BinaryReader(stream, Encoding.UTF8)) {
        string magic = r.ReadString();
        int ver = r.ReadInt32();
        if (magic == "UFPL2" && ver == 2) {
          ledgerProfile = r.ReadString();
          ledgerStateDir = r.ReadString();
          if (String.IsNullOrEmpty(ledgerStateDir)) {
            throw new IOException("Private protection ledger missing state directory");
          }
        } else {
          throw new IOException("Unsupported or legacy private protection ledger without state directory: " + ledgerPath);
        }
        int count = r.ReadInt32();
        if (count < 0 || count > MaxJournalPathListCount) throw new IOException("Invalid entry count in private protection ledger");
        var list = new List<PrivateProtectionEntry>(count);
        for (int i = 0; i < count; ++i) {
          list.Add(new PrivateProtectionEntry { Path = r.ReadString(), FileId = r.ReadString() });
        }
        return list;
      }
    }

    static SafeFileHandle OpenProtectPinnedHandle(string targetPath, uint access, out int openErr) {
      openErr = 0;
      SafeFileHandle h = CreateFileW(
        targetPath,
        access,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero);
      if (h.IsInvalid) {
        openErr = Marshal.GetLastWin32Error();
        h.Dispose();
        return null;
      }
      return h;
    }

    static bool VerifyPinnedHandleFileIdentityForProtect(SafeFileHandle handle, string expectedFileId, out bool isReparse, out bool isDir) {
      isReparse = false;
      isDir = false;
      ByHandleFileInformation fi;
      if (!GetFileInformationByHandle(handle, out fi)) return false;
      isReparse = (fi.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
      isDir = (fi.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
      if (isReparse) return false;
      if (String.IsNullOrEmpty(expectedFileId)) return true;
      return HandleMatchesExpectedFileIdentity(handle, fi, expectedFileId);
    }

    static long ReadPinnedHandleChangeTimeForProtect(SafeFileHandle handle, string path) {
      FileBasicInfoData bi;
      if (!GetFileInformationByHandleEx(handle, FileBasicInfo, out bi, (uint)Marshal.SizeOf(typeof(FileBasicInfoData)))) {
        int e = Marshal.GetLastWin32Error();
        throw new IOException("Failed to read ChangeTime on " + path + ": " + new Win32Exception(e).Message, new Win32Exception(e));
      }
      if ((bi.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        throw new IOException("Reparse point in private protection target: " + path);
      }
      return bi.ChangeTime;
    }

    static bool TryOpenProtectById(string targetPath, string targetFid, out SafeFileHandle pinned, out ByIdOpenStatus status) {
      return OpenHandleByNtfsFileId(targetPath, targetFid, READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES, out pinned, out status);
    }

    static void AcquirePrivateRootProtections(string sharedDirectory, string userDirectory, string profile,
        SecurityIdentifier principal, string workspace, string[] effectiveDenied, string[] deniedFileIds, string[] readPaths) {
      if (effectiveDenied == null || deniedFileIds == null) return;
      var targets = new List<PrivateProtectionEntry>();
      var seenFids = new Dictionary<string, bool>(StringComparer.Ordinal);
      for (int i = 0; i < effectiveDenied.Length && i < deniedFileIds.Length; ++i) {
        string target = effectiveDenied[i];
        string fid = deniedFileIds[i];
        if (String.IsNullOrEmpty(target) || String.IsNullOrEmpty(fid)) continue;
        if (!IsTopLevelPrivateBeneathGrantedRoot(target, effectiveDenied, workspace, readPaths)) continue;
        string canonicalFid = CanonicalProtectFileId(fid);
        if (!seenFids.ContainsKey(canonicalFid)) {
          seenFids[canonicalFid] = true;
          targets.Add(new PrivateProtectionEntry { Path = target, FileId = fid });
        }
      }
      if (targets.Count == 0) return;
      var forbidden = BuildForbiddenAppContainerSids(principal);
      var principalOnly = new List<SecurityIdentifier>();
      if (principal != null) principalOnly.Add(principal);
      SavePrivateProtectionLedger(ProtectLedgerPath(userDirectory, profile), profile, sharedDirectory, targets);
      for (int i = 0; i < targets.Count; ++i) {
        string targetPath = targets[i].Path;
        string targetFid = targets[i].FileId;
        string fidHash = CanonicalProtectStateHash(targetFid);
        string statePath = ProtectStatePath(sharedDirectory, targetFid);
        Serialized("Path-Protect-" + fidHash, delegate {
          int openErr;
          using (SafeFileHandle handle = OpenProtectPinnedHandle(targetPath, READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES, out openErr)) {
            if (handle == null) {
              throw new IOException("Failed to open pinned handle for private protection on " + targetPath + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
            }
            bool isRep, isDir;
            bool okFid = VerifyPinnedHandleFileIdentityForProtect(handle, targetFid, out isRep, out isDir);
            if (isRep) throw new IOException("Reparse point in private protection target: " + targetPath);
            if (!okFid) throw new IOException("File-ID mismatch protecting private target: " + targetPath);
            bool completed = false;
            for (int attempt = 0; attempt < 5; ++attempt) {
              long preChangeTime = ReadPinnedHandleChangeTimeForProtect(handle, targetPath);
              PrivateProtectionState state = LoadPrivateProtectionState(statePath, targetFid);
              bool hadCommittedState = state != null && (state.OriginallyProtected || state.AppliedByLauncher);
              IntPtr owner, group, oldDacl, sacl, sd;
              uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                out owner, out group, out oldDacl, out sacl, out sd);
              if (err != 0) {
                throw new IOException("Failed to inspect DACL before private protection on " + targetPath + ": " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
              }
              bool currentlyProtected;
              List<byte[]> beforeAllAces;
              var explicitAces = new List<byte[]>();
              var copiedAces = new List<byte[]>();
              try {
                if (oldDacl == IntPtr.Zero) {
                  throw new IOException("Cannot protect private target with NULL DACL: " + targetPath);
                }
                currentlyProtected = ReadDescriptorProtectedFailClosed(sd, targetPath);
                beforeAllAces = SnapshotAllRawAcesFailClosed(oldDacl, targetPath);
                if (!currentlyProtected) {
                  for (int a = 0; a < beforeAllAces.Count; ++a) {
                    byte[] orig = beforeAllAces[a];
                    bool isInherited = (orig[1] & INHERITED_ACE) != 0;
                    bool isOwnAllow = orig[0] == ACCESS_ALLOWED_ACE_TYPE && RawAceMatchesAnySid(orig, principalOnly);
                    if (isOwnAllow) continue;
                    byte[] copy = new byte[orig.Length];
                    Buffer.BlockCopy(orig, 0, copy, 0, orig.Length);
                    if (!isInherited) {
                      explicitAces.Add(copy);
                    } else {
                      copy[1] = (byte)(copy[1] & unchecked((byte)~INHERITED_ACE));
                      copiedAces.Add(copy);
                    }
                  }
                }
              } finally {
                if (sd != IntPtr.Zero) LocalFree(sd);
              }
              if (currentlyProtected) {
                if (state == null) {
                  state = new PrivateProtectionState {
                    FileId = CanonicalProtectFileId(targetFid),
                    CanonicalPath = CanonicalTargetPath(targetPath),
                    OriginallyProtected = true,
                    AppliedByLauncher = false,
                    CopiedAces = new List<byte[]>(),
                  };
                  state.Holders.Add(profile);
                } else if (!hadCommittedState && state.Holders.Count == 1 && state.Holders[0] == profile) {
                  // Previous attempt wrote only a provisional state before OCC detected an external writer protecting the DACL.
                  state.OriginallyProtected = true;
                  state.AppliedByLauncher = false;
                  state.CopiedAces = new List<byte[]>();
                } else {
                  if (!state.Holders.Contains(profile)) state.Holders.Add(profile);
                }
                SavePrivateProtectionState(statePath, state);
                completed = true;
                break;
              }
              bool createdProvisionalOnly = state == null;
              if (state == null) {
                state = new PrivateProtectionState {
                  FileId = CanonicalProtectFileId(targetFid),
                  CanonicalPath = CanonicalTargetPath(targetPath),
                  OriginallyProtected = false,
                  AppliedByLauncher = false,
                  CopiedAces = copiedAces,
                };
                state.Holders.Add(profile);
              } else {
                if (!state.Holders.Contains(profile)) state.Holders.Add(profile);
                if (!state.OriginallyProtected) {
                  state.CopiedAces = copiedAces;
                }
              }
              // Single-snapshot OCC: persist provisional exact copiedAces before SetSecurityInfo,
              // then verify ChangeTime + live DACL match our single snapshot before writing.
              SavePrivateProtectionState(statePath, state);
              var newAces = new List<byte[]>(explicitAces.Count + copiedAces.Count);
              newAces.AddRange(explicitAces);
              newAces.AddRange(copiedAces);
              IntPtr newAcl = BuildAclFromRawAces(newAces);
              bool occConflict = false;
              try {
                long checkChangeTime = ReadPinnedHandleChangeTimeForProtect(handle, targetPath);
                IntPtr cOwner, cGroup, cDacl, cSacl, cSd;
                uint cErr = GetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                  out cOwner, out cGroup, out cDacl, out cSacl, out cSd);
                if (cErr != 0) {
                  throw new IOException("Failed to re-verify DACL before protecting " + targetPath + ": " + new Win32Exception((int)cErr).Message, new Win32Exception((int)cErr));
                }
                try {
                  bool cProtected = ReadDescriptorProtectedFailClosed(cSd, targetPath);
                  if (checkChangeTime != preChangeTime || cProtected != currentlyProtected ||
                      cDacl == IntPtr.Zero || !RawAceListsEqualExact(beforeAllAces, SnapshotAllRawAcesFailClosed(cDacl, targetPath))) {
                    occConflict = true;
                  }
                } finally {
                  if (cSd != IntPtr.Zero) LocalFree(cSd);
                }
                if (!occConflict) {
                  uint setErr = SetSecurityInfo(handle, SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    IntPtr.Zero, IntPtr.Zero, newAcl, IntPtr.Zero);
                  if (setErr != 0) {
                    throw new IOException("Failed to protect DACL on " + targetPath + ": " + new Win32Exception((int)setErr).Message, new Win32Exception((int)setErr));
                  }
                  state.AppliedByLauncher = true;
                  SavePrivateProtectionState(statePath, state);
                }
              } finally {
                Marshal.FreeHGlobal(newAcl);
              }
              if (occConflict) {
                if (createdProvisionalOnly && !state.AppliedByLauncher && state.Holders.Count == 1 && state.Holders[0] == profile) {
                  DeleteProtectFileStrict(statePath);
                }
                continue;
              }
              IntPtr vOwner, vGroup, vDacl, vSacl, vSd;
              uint vErr = GetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                out vOwner, out vGroup, out vDacl, out vSacl, out vSd);
              if (vErr != 0) {
                throw new IOException("Failed to verify protected DACL on " + targetPath + ": " + new Win32Exception((int)vErr).Message, new Win32Exception((int)vErr));
              }
              try {
                if (!ReadDescriptorProtectedFailClosed(vSd, targetPath)) {
                  throw new IOException("Protected DACL flag did not persist on " + targetPath);
                }
                if (DaclAllowsAnyAppContainerSid(vDacl, forbidden, targetPath)) {
                  throw new IOException("Private target retains AppContainer ALLOW ACE after protection on " + targetPath);
                }
              } finally {
                if (vSd != IntPtr.Zero) LocalFree(vSd);
              }
              completed = true;
              break;
            }
            if (!completed) {
              throw new IOException("Concurrent ACL updates prevented protecting private target: " + targetPath);
            }
          }
        });
      }
    }

    static void VerifySingleHandleNoAppContainerAllow(SafeFileHandle handle, string path, string expectedFid, List<SecurityIdentifier> forbidden, out bool isDir) {
      bool isRep;
      bool okFid = VerifyPinnedHandleFileIdentityForProtect(handle, expectedFid, out isRep, out isDir);
      if (isRep) throw new IOException("Reparse point in private target verification: " + path);
      if (!okFid) throw new IOException("File-ID mismatch in private target verification: " + path);
      IntPtr owner, group, dacl, sacl, sd;
      uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
        out owner, out group, out dacl, out sacl, out sd);
      if (err != 0) {
        throw new IOException("Failed to verify private DACL on " + path + ": " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
      }
      try {
        if (DaclAllowsAnyAppContainerSid(dacl, forbidden, path)) {
          throw new IOException("Private target retains effective AppContainer ALLOW ACE before launch: " + path);
        }
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    static void VerifyPrivateRootsNoAppContainerAllow(SecurityIdentifier principal, string workspace,
        string[] effectiveDenied, string[] deniedFileIds, string[] readPaths) {
      if (effectiveDenied == null) return;
      var forbidden = BuildForbiddenAppContainerSids(principal);
      for (int i = 0; i < effectiveDenied.Length; ++i) {
        string root = effectiveDenied[i];
        string fid = (deniedFileIds != null && i < deniedFileIds.Length && !String.IsNullOrEmpty(deniedFileIds[i])) ? deniedFileIds[i] : null;
        if (String.IsNullOrEmpty(root)) continue;
        bool isDir = false;
        int openErr;
        using (SafeFileHandle handle = OpenProtectPinnedHandle(root, READ_CONTROL | FILE_READ_ATTRIBUTES, out openErr)) {
          if (handle == null) {
            if ((openErr == 2 || openErr == 3) && String.IsNullOrEmpty(fid)) continue;
            throw new IOException("Failed to verify private root DACL on " + root + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
          }
          VerifySingleHandleNoAppContainerAllow(handle, root, fid, forbidden, out isDir);
        }
        if (isDir && IsBeneathAnyGrantedRoot(root, workspace, readPaths)) {
          var pending = new Stack<string>();
          pending.Push(root);
          while (pending.Count > 0) {
            foreach (var child in new DirectoryInfo(pending.Pop()).EnumerateFileSystemInfos()) {
              if ((child.Attributes & FileAttributes.ReparsePoint) != 0) {
                throw new IOException("Private reparse point");
              }
              int chErr;
              using (SafeFileHandle ch = OpenProtectPinnedHandle(child.FullName, READ_CONTROL | FILE_READ_ATTRIBUTES, out chErr)) {
                if (ch == null) {
                  throw new IOException("Failed to verify private descendant DACL on " + child.FullName + ": " + new Win32Exception(chErr).Message, new Win32Exception(chErr));
                }
                bool childIsDir;
                VerifySingleHandleNoAppContainerAllow(ch, child.FullName, null, forbidden, out childIsDir);
              }
              if (child is DirectoryInfo) pending.Push(child.FullName);
            }
          }
        }
      }
    }

    static void ReleasePrivateRootProtections(string sharedDirectory, string userDirectory, string profile) {
      if (String.IsNullOrEmpty(userDirectory) || String.IsNullOrEmpty(profile)) return;
      string ledgerPath = ProtectLedgerPath(userDirectory, profile);
      string ledgerProfile;
      string ledgerStateDir;
      List<PrivateProtectionEntry> entries = LoadPrivateProtectionLedger(ledgerPath, out ledgerProfile, out ledgerStateDir);
      if (entries == null) return;
      if (String.IsNullOrEmpty(ledgerStateDir)) {
        throw new IOException("Private protection ledger missing state directory: " + ledgerPath);
      }
      Exception failure = null;
      for (int i = entries.Count - 1; i >= 0; --i) {
        string targetPath = entries[i].Path;
        string targetFid = entries[i].FileId;
        if (String.IsNullOrEmpty(targetFid)) continue;
        string fidHash = CanonicalProtectStateHash(targetFid);
        try {
          Serialized("Path-Protect-" + fidHash, delegate {
            // Inspect and resolve state strictly INSIDE the per-target mutex, opening
            // directly without File.Exists so access/I/O failures NEVER discard the ledger!
            FileAttributes dirAttrs = File.GetAttributes(ledgerStateDir);
            if ((dirAttrs & FileAttributes.Directory) == 0 || (dirAttrs & FileAttributes.ReparsePoint) != 0) {
              throw new IOException("Private protection state directory invalid or reparse: " + ledgerStateDir);
            }
            string statePath = ProtectStatePath(ledgerStateDir, targetFid);
            PrivateProtectionState state = LoadPrivateProtectionState(statePath, targetFid);
            if (state == null) return;
            if (!state.Holders.Remove(profile)) return;
            if (state.Holders.Count > 0) {
              SavePrivateProtectionState(statePath, state);
              return;
            }
            if (!state.OriginallyProtected) {
              int openErr;
              SafeFileHandle handle = OpenProtectPinnedHandle(targetPath, READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES, out openErr);
              bool needById = false;
              Exception directErr = null;
              if (handle == null) {
                needById = true;
                if (openErr == 5) directErr = new UnauthorizedAccessException("Access denied restoring DACL inheritance on " + targetPath);
                else if (openErr != 2 && openErr != 3) directErr = new IOException("Failed to open handle restoring DACL inheritance on " + targetPath + ": " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
              } else {
                bool isRep, isDir;
                bool okFid = VerifyPinnedHandleFileIdentityForProtect(handle, targetFid, out isRep, out isDir);
                if (isRep || !okFid) {
                  handle.Dispose();
                  handle = null;
                  needById = true;
                }
              }
              if (needById) {
                SafeFileHandle pinned;
                ByIdOpenStatus status;
                if (TryOpenProtectById(targetPath, targetFid, out pinned, out status)) {
                  handle = pinned;
                } else if (status == ByIdOpenStatus.ConfirmedDeletedOnMatchingVolume) {
                  DeleteProtectFileStrict(statePath);
                  return;
                } else {
                  if (directErr != null) throw directErr;
                  throw new IOException("Failed to locate private target by File-ID while restoring DACL inheritance on " + targetPath + " (" + status + ")");
                }
              }
              using (handle) {
                IntPtr owner, group, curDacl, sacl, sd;
                uint err = GetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                  out owner, out group, out curDacl, out sacl, out sd);
                if (err != 0) {
                  throw new IOException("Failed to read DACL while restoring inheritance on " + targetPath + ": " + new Win32Exception((int)err).Message, new Win32Exception((int)err));
                }
                bool isProtected;
                var remainingExplicit = new List<byte[]>();
                try {
                  isProtected = ReadDescriptorProtectedFailClosed(sd, targetPath);
                  if (isProtected) {
                    if (curDacl == IntPtr.Zero) {
                      throw new IOException("Protected private target unexpectedly has NULL DACL during restoration on " + targetPath);
                    }
                    bool[] matchedCopied = new bool[state.CopiedAces.Count];
                    List<byte[]> curAces = SnapshotAllRawAcesFailClosed(curDacl, targetPath);
                    for (int a = 0; a < curAces.Count; ++a) {
                      byte[] raw = curAces[a];
                      if ((raw[1] & INHERITED_ACE) != 0) continue;
                      bool wasCopied = false;
                      for (int j = 0; j < state.CopiedAces.Count; ++j) {
                        if (!matchedCopied[j] && AceBytesEqual(raw, state.CopiedAces[j])) {
                          matchedCopied[j] = true;
                          wasCopied = true;
                          break;
                        }
                      }
                      if (!wasCopied) remainingExplicit.Add(raw);
                    }
                  }
                } finally {
                  if (sd != IntPtr.Zero) LocalFree(sd);
                }
                if (isProtected) {
                  IntPtr restoredAcl = BuildAclFromRawAces(remainingExplicit);
                  try {
                    uint setErr = SetSecurityInfo(handle, SE_FILE_OBJECT,
                      DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
                      IntPtr.Zero, IntPtr.Zero, restoredAcl, IntPtr.Zero);
                    if (setErr != 0) {
                      throw new IOException("Failed to restore unprotected DACL inheritance on " + targetPath + ": " + new Win32Exception((int)setErr).Message, new Win32Exception((int)setErr));
                    }
                  } finally {
                    Marshal.FreeHGlobal(restoredAcl);
                  }
                  IntPtr vOwner, vGroup, vDacl, vSacl, vSd;
                  uint vErr = GetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                    out vOwner, out vGroup, out vDacl, out vSacl, out vSd);
                  if (vErr != 0) {
                    throw new IOException("Failed to verify restored DACL inheritance on " + targetPath + ": " + new Win32Exception((int)vErr).Message, new Win32Exception((int)vErr));
                  }
                  try {
                    if (ReadDescriptorProtectedFailClosed(vSd, targetPath)) {
                      throw new IOException("DACL remained protected after restoration on " + targetPath);
                    }
                  } finally {
                    if (vSd != IntPtr.Zero) LocalFree(vSd);
                  }
                }
              }
            }
            DeleteProtectFileStrict(statePath);
          });
        } catch (Exception e) {
          if (failure == null) failure = e;
        }
      }
      if (failure != null) throw failure;
      DeleteProtectFileStrict(ledgerPath);
    }

    static void SweepOrphanPrivateProtections(string journalDir, string sharedDirectory) {
      if (String.IsNullOrEmpty(journalDir)) return;
      string[] protectFiles;
      try { protectFiles = Directory.GetFiles(journalDir, "*.protect"); }
      catch (DirectoryNotFoundException) { return; }
      for (int i = 0; i < protectFiles.Length; ++i) {
        string file = protectFiles[i];
        string profile = Path.GetFileNameWithoutExtension(file);
        if (String.IsNullOrEmpty(profile)) continue;
        string aclPath = Path.Combine(journalDir, profile + ".acl");
        if (File.Exists(aclPath)) continue;
        ReleasePrivateRootProtections(sharedDirectory, journalDir, profile);
      }
    }

    static bool IsUnderAnyRoot(string[] roots, string candidate) {
      if (roots == null || String.IsNullOrEmpty(candidate)) return false;
      for (int i = 0; i < roots.Length; ++i) {
        if (!String.IsNullOrEmpty(roots[i]) && IsSameOrDescendant(roots[i], candidate)) return true;
      }
      return false;
    }

    static void AddDeniedIfUnderWorkspace(List<string> list, string workspace, string candidate) {
      if (String.IsNullOrEmpty(candidate) || !IsSameOrDescendant(workspace, candidate)) return;
      string canonicalCandidate = CanonicalTargetPath(candidate);
      for (int i = 0; i < list.Count; ++i) {
        if (String.Equals(CanonicalTargetPath(list[i]), canonicalCandidate, StringComparison.Ordinal)) return;
      }
      list.Add(candidate);
    }

    static bool IsLpacAccessibleSid(SecurityIdentifier sid, SecurityIdentifier principal) {
      if (sid == null) return true;
      if (principal != null && sid.Equals(principal)) return true;
      if (sid.IsWellKnown(WellKnownSidType.WorldSid) ||
          sid.IsWellKnown(WellKnownSidType.AuthenticatedUserSid) ||
          sid.IsWellKnown(WellKnownSidType.BuiltinUsersSid) ||
          sid.IsWellKnown(WellKnownSidType.AnonymousSid)) {
        return true;
      }
      string val = sid.Value;
      if (String.IsNullOrEmpty(val)) return true;
      if (String.Equals(val, "S-1-15-2-1", StringComparison.OrdinalIgnoreCase) ||
          String.Equals(val, "S-1-15-2-2", StringComparison.OrdinalIgnoreCase) ||
          val.StartsWith("S-1-15-2-", StringComparison.OrdinalIgnoreCase) ||
          val.StartsWith("S-1-15-3-", StringComparison.OrdinalIgnoreCase)) {
        return true;
      }
      return false;
    }

    static bool IsDaclProvenInaccessibleToLpac(string path, SecurityIdentifier principal) {
      if (String.IsNullOrEmpty(path)) return false;
      if (!Directory.Exists(path) && !File.Exists(path)) return false;
      if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) return false;
      IntPtr owner, group, daclPtr, sacl, sd;
      uint err = GetNamedSecurityInfoW(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
        out owner, out group, out daclPtr, out sacl, out sd);
      if (err != 0) return false;
      try {
        if (daclPtr == IntPtr.Zero) return false;
        uint aceCount = GetAclAceCount(daclPtr);
        for (uint i = 0; i < aceCount; ++i) {
          IntPtr acePtr;
          if (!GetAce(daclPtr, i, out acePtr)) return false;
          AceHeader header = (AceHeader)Marshal.PtrToStructure(acePtr, typeof(AceHeader));
          if (header.AceType == ACCESS_DENIED_ACE_TYPE) continue;
          if (header.AceType != ACCESS_ALLOWED_ACE_TYPE || header.AceSize < 16) return false;
          IntPtr aceSid = new IntPtr(acePtr.ToInt64() + 8);
          if (!IsValidSid(aceSid)) return false;
          var acePrincipal = new SecurityIdentifier(aceSid);
          if (IsLpacAccessibleSid(acePrincipal, principal)) return false;
        }
        return true;
      } catch (Exception) {
        return false;
      } finally {
        if (sd != IntPtr.Zero) LocalFree(sd);
      }
    }

    static bool IsExternalTreeProvenInaccessibleToLpac(string rootPath, SecurityIdentifier principal) {
      try {
        if (!IsDaclProvenInaccessibleToLpac(rootPath, principal)) return false;
        if (!Directory.Exists(rootPath)) return true;
        var pending = new Stack<string>();
        pending.Push(rootPath);
        while (pending.Count > 0) {
          foreach (var child in new DirectoryInfo(pending.Pop()).EnumerateFileSystemInfos()) {
            if ((child.Attributes & FileAttributes.ReparsePoint) != 0) return false;
            if (!IsDaclProvenInaccessibleToLpac(child.FullName, principal)) return false;
            if (child is DirectoryInfo) pending.Push(child.FullName);
          }
        }
        return true;
      } catch (Exception) {
        return false;
      }
    }

    // Shared filter used identically by BOTH PreflightDeniedPaths and Provision so
    // preflight and ACL provisioning never disagree. Under LPAC, keep ALL private
    // roots inside workspace or granted readPaths, and skip an external private
    // root ONLY when inspecting the live DACL proves it (and descendants) is
    // non-NULL with zero Allow ACEs granting access to S-1-15-2-1, S-1-15-2-2,
    // WorldSid, AuthenticatedUserSid, BuiltinUsersSid, AnonymousSid, principal,
    // or any AppContainer/capability SID (failing closed whenever accessible or
    // uncertain).
    static string[] EffectiveDeniedRoots(bool app, string workspace, string[] readPaths, string[] denied, SecurityIdentifier principal) {
      var deniedList = new List<string>();
      if (denied != null) {
        foreach (var deniedRoot in denied) {
          if (String.IsNullOrEmpty(deniedRoot)) continue;
          bool insideGranted = IsSameOrDescendant(workspace, deniedRoot) || IsUnderAnyRoot(readPaths, deniedRoot);
          if (app && !insideGranted && IsExternalTreeProvenInaccessibleToLpac(deniedRoot, principal)) {
            continue;
          }
          deniedList.Add(deniedRoot);
        }
      }
      return deniedList.ToArray();
    }

    static void PreflightDeniedPaths(string[] effectiveDenied) {
      // Refuse private trees with protected descendant DACLs or reparse
      // points: they cannot inherit the private-root deny reliably.
      if (effectiveDenied == null) return;
      foreach (string path in effectiveDenied) {
        if (!Directory.Exists(path)) continue;
        var pending = new Stack<string>(); pending.Push(path);
        while (pending.Count > 0) {
          foreach (var child in new DirectoryInfo(pending.Pop()).EnumerateFileSystemInfos()) {
            if ((child.Attributes & FileAttributes.ReparsePoint) != 0) throw new IOException("Private reparse point");
            var dir = child as DirectoryInfo;
            if ((dir != null ? (FileSystemSecurity)dir.GetAccessControl() : ((FileInfo)child).GetAccessControl()).AreAccessRulesProtected)
              throw new IOException("Private object has protected DACL");
            if (dir != null) pending.Push(child.FullName);
          }
        }
      }
    }

    static string NextExpectedFileId(string[] fileIds, ref int index) {
      string fid = (fileIds != null && index < fileIds.Length) ? fileIds[index] : null;
      index++;
      return !String.IsNullOrEmpty(fid) ? fid : null;
    }

    static void Provision(Resources resources, string legacyDirectory, string profile, SecurityIdentifier principal,
                          bool app, string workspace, bool readOnly, string[] effectiveDeniedRoots, string[] readPaths) {
      bool setLabel = !app && !readOnly;
      string sharedDirectory = SharedGrantsDirectory(workspace, setLabel);
      string userDirectory = UserGrantsDirectory();
      string journalDirectory = UserJournalDirectory(userDirectory);
      string[] safeReadPaths = readPaths != null ? readPaths : new string[0];
      var deniedList = new List<string>(effectiveDeniedRoots != null ? effectiveDeniedRoots : new string[0]);
      AddDeniedIfUnderWorkspace(deniedList, workspace, sharedDirectory);
      AddDeniedIfUnderWorkspace(deniedList, workspace, userDirectory);
      string[] effectiveDenied = deniedList.ToArray();
      if (effectiveDenied.Length > MaxJournalPathListCount || safeReadPaths.Length > MaxJournalPathListCount) {
        throw new IOException("Sandbox path list exceeds maximum recovery journal limit (" + MaxJournalPathListCount.ToString(CultureInfo.InvariantCulture) + ")");
      }
      string principalSidValue = principal != null ? principal.Value : null;
      string adminSharedForSec = TryGetVerifiedAdminSharedGrantsDir();
      string secondarySharedDir = !String.IsNullOrEmpty(adminSharedForSec) ? adminSharedForSec : sharedDirectory;
      Serialized("", delegate {
        SweepStaleJournals(journalDirectory, sharedDirectory, false);
        SweepStaleJournals(userDirectory, sharedDirectory, true);
        if (!String.Equals(CanonicalTargetPath(userDirectory), CanonicalTargetPath(sharedDirectory), StringComparison.Ordinal)) {
          SweepOrphanSharedStates(userDirectory);
        }
        if (!String.IsNullOrEmpty(legacyDirectory) &&
            !String.Equals(CanonicalTargetPath(legacyDirectory), CanonicalTargetPath(sharedDirectory), StringComparison.Ordinal) &&
            !String.Equals(CanonicalTargetPath(legacyDirectory), CanonicalTargetPath(userDirectory), StringComparison.Ordinal) &&
            !String.Equals(CanonicalTargetPath(legacyDirectory), CanonicalTargetPath(journalDirectory), StringComparison.Ordinal) &&
            Directory.Exists(legacyDirectory)) {
          SweepStaleJournals(legacyDirectory, sharedDirectory, false);
          SweepOrphanSharedStates(legacyDirectory);
        }
        SweepOrphanSharedStates(sharedDirectory);
        SharedPathState sharedState = AcquirePathState(sharedDirectory, workspace, profile, setLabel, principalSidValue);
        FileSystemRights workspaceRights = readOnly ? FileSystemRights.ReadAndExecute : FileSystemRights.Modify;
        bool skipWorkspaceAcl = false;
        string[] deniedFileIds = new string[effectiveDenied.Length];
        string[] extraReadFileIds = new string[safeReadPaths.Length];
        bool owned = false;
        var acquiredSecondaryStates = new List<KeyValuePair<string, string>>();
        try {
          if (setLabel && (sharedState == null || String.IsNullOrEmpty(sharedState.FileId))) {
            throw new IOException("Refusing to lower workspace mandatory integrity label without a verified NTFS File-ID: " + workspace);
          }
          skipWorkspaceAcl = !app && DaclAlreadyGrantsRestrictedAccess(workspace, workspaceRights, principal);
          if (!skipWorkspaceAcl && (sharedState == null || String.IsNullOrEmpty(sharedState.FileId))) {
            throw new IOException("Refusing to provision workspace ACL without a verified File-ID: " + workspace);
          }
          var nullDaclPaths = new List<string>();
          var nullDaclFileIds = new List<string>();
          var seenNullDaclFileIds = new HashSet<string>(StringComparer.Ordinal);
          if (sharedState.WasNullDacl) {
            nullDaclPaths.Add(workspace);
            if (!String.IsNullOrEmpty(sharedState.FileId) && seenNullDaclFileIds.Add(sharedState.FileId)) {
              nullDaclFileIds.Add(sharedState.FileId);
            }
          }
          var secondaryNullDaclByFileId = new Dictionary<string, bool>(StringComparer.Ordinal);
          if (!String.IsNullOrEmpty(sharedState.FileId)) {
            secondaryNullDaclByFileId[sharedState.FileId] = sharedState.WasNullDacl;
          }
          for (int i = 0; i < effectiveDenied.Length; ++i) {
            bool deniedIsNullDacl;
            string deniedFid = CaptureSecondaryTargetFileId(effectiveDenied[i], out deniedIsNullDacl);
            deniedFileIds[i] = deniedFid;
            if (!String.IsNullOrEmpty(deniedFid)) {
              bool knownNull;
              if (!secondaryNullDaclByFileId.TryGetValue(deniedFid, out knownNull)) {
                SharedPathState secState = AcquirePathState(secondarySharedDir, effectiveDenied[i], profile, false, principalSidValue, deniedFid);
                if (secState == null || !String.Equals(secState.FileId, deniedFid, StringComparison.Ordinal)) {
                  if (secState != null && !String.IsNullOrEmpty(secState.FileId)) {
                    try { ReleasePathState(secondarySharedDir, effectiveDenied[i], profile, false, "", secState.FileId); } catch {}
                  }
                  throw new IOException("Secondary denied target File-ID changed during shared state acquisition on " + effectiveDenied[i]);
                }
                acquiredSecondaryStates.Add(new KeyValuePair<string, string>(effectiveDenied[i], deniedFid));
                knownNull = deniedIsNullDacl || secState.WasNullDacl;
                secondaryNullDaclByFileId[deniedFid] = knownNull;
              } else {
                knownNull = knownNull || deniedIsNullDacl;
                secondaryNullDaclByFileId[deniedFid] = knownNull;
              }
              if (knownNull) {
                nullDaclPaths.Add(effectiveDenied[i]);
                if (seenNullDaclFileIds.Add(deniedFid)) nullDaclFileIds.Add(deniedFid);
              }
            }
          }
          for (int i = 0; i < safeReadPaths.Length; ++i) {
            bool readIsNullDacl;
            string readFid = CaptureSecondaryTargetFileId(safeReadPaths[i], out readIsNullDacl);
            extraReadFileIds[i] = readFid;
            if (!String.IsNullOrEmpty(readFid)) {
              bool knownNull;
              if (!secondaryNullDaclByFileId.TryGetValue(readFid, out knownNull)) {
                SharedPathState secState = AcquirePathState(secondarySharedDir, safeReadPaths[i], profile, false, principalSidValue, readFid);
                if (secState == null || !String.Equals(secState.FileId, readFid, StringComparison.Ordinal)) {
                  if (secState != null && !String.IsNullOrEmpty(secState.FileId)) {
                    try { ReleasePathState(secondarySharedDir, safeReadPaths[i], profile, false, "", secState.FileId); } catch {}
                  }
                  throw new IOException("Secondary extra-read target File-ID changed during shared state acquisition on " + safeReadPaths[i]);
                }
                acquiredSecondaryStates.Add(new KeyValuePair<string, string>(safeReadPaths[i], readFid));
                knownNull = readIsNullDacl || secState.WasNullDacl;
                secondaryNullDaclByFileId[readFid] = knownNull;
              } else {
                knownNull = knownNull || readIsNullDacl;
                secondaryNullDaclByFileId[readFid] = knownNull;
              }
              if (knownNull) {
                nullDaclPaths.Add(safeReadPaths[i]);
                if (seenNullDaclFileIds.Add(readFid)) nullDaclFileIds.Add(readFid);
              }
            }
          }
          if (effectiveDenied.Length > MaxJournalPathListCount ||
              safeReadPaths.Length > MaxJournalPathListCount ||
              deniedFileIds.Length > MaxJournalPathListCount ||
              extraReadFileIds.Length > MaxJournalPathListCount ||
              nullDaclPaths.Count > MaxJournalNullDaclCount ||
              nullDaclFileIds.Count > MaxJournalNullDaclCount) {
            throw new IOException("Sandbox recovery journal entry count exceeds maximum bound");
          }
          string originalLabel = setLabel ? sharedState.OriginalLabelSddl : "";
          string record = Path.Combine(journalDirectory, profile + ".acl");
          string pending = record + ".pending";
          using (var stream = new FileStream(pending, FileMode.CreateNew, FileAccess.Write, FileShare.None))
          using (var writer = new BinaryWriter(stream, Encoding.UTF8)) {
            writer.Write(profile); writer.Write(principal.Value); writer.Write(app);
            writer.Write(workspace); writer.Write(readOnly); writer.Write(effectiveDenied.Length);
            foreach (var path in effectiveDenied) writer.Write(path);
            foreach (var path in safeReadPaths) writer.Write(path);
            writer.Write("");
            writer.Write(setLabel);
            writer.Write(originalLabel);
            writer.Write(skipWorkspaceAcl);
            writer.Write(nullDaclPaths.Count);
            foreach (var path in nullDaclPaths) writer.Write(path);
            writer.Write(sharedState.FileId != null ? sharedState.FileId : "");
            writer.Write(deniedFileIds.Length);
            foreach (var fid in deniedFileIds) writer.Write(fid != null ? fid : "");
            writer.Write(extraReadFileIds.Length);
            foreach (var fid in extraReadFileIds) writer.Write(fid != null ? fid : "");
            writer.Write(nullDaclFileIds.Count);
            foreach (var fid in nullDaclFileIds) writer.Write(fid);
            writer.Write(false); // WorkspaceLabelReleased
            writer.Flush(); stream.Flush(true);
          }
          File.Move(pending, record);
          var lease = new FileStream(record, FileMode.Open, FileAccess.Read, FileShare.Read);
          resources.Own(delegate { Serialized("", delegate {
            Undo(sharedDirectory, record, lease);
            File.Delete(record);
          }); });
          owned = true;
        } catch {
          if (!owned) {
            for (int i = acquiredSecondaryStates.Count - 1; i >= 0; --i) {
              try { ReleasePathState(secondarySharedDir, acquiredSecondaryStates[i].Key, profile, false, "", acquiredSecondaryStates[i].Value); } catch {}
            }
            try { ReleasePathState(sharedDirectory, workspace, profile, false, "", sharedState != null ? sharedState.FileId : null); } catch {}
          }
          throw;
        }
        if (app) {
          IntPtr createdSid;
          Marshal.ThrowExceptionForHR(CreateAppContainerProfile(profile, profile, profile, IntPtr.Zero, 0, out createdSid));
          FreeSid(createdSid);
          AcquirePrivateRootProtections(sharedDirectory, journalDirectory, profile, principal, workspace, effectiveDenied, deniedFileIds, readPaths);
        }
        int readIdx = 0;
        if (readPaths != null) {
          foreach (var path in readPaths) ChangeRule(path, principal, FileSystemRights.ReadAndExecute, AccessControlType.Allow, true, false, NextExpectedFileId(extraReadFileIds, ref readIdx));
        }
        if (!skipWorkspaceAcl) ChangeRule(workspace, principal, workspaceRights, AccessControlType.Allow, true, false, !String.IsNullOrEmpty(sharedState.FileId) ? sharedState.FileId : null);
        int deniedIdx = 0;
        foreach (var path in effectiveDenied) ChangeRule(path, principal, FileSystemRights.FullControl, AccessControlType.Deny, true, false, NextExpectedFileId(deniedFileIds, ref deniedIdx));
        if (app) VerifyPrivateRootsNoAppContainerAllow(principal, workspace, effectiveDenied, deniedFileIds, readPaths);
        if (setLabel) SetLowIntegrityLabel(workspace, sharedState.FileId);
      });
    }

    static void FreeSidArray(IntPtr array, uint count) {
      for (int i=0; i<count; ++i) LocalFree(Marshal.ReadIntPtr(array, i * IntPtr.Size));
      LocalFree(array);
    }
    static SecurityIdentifier WorkspaceCapability(string name) {
      IntPtr groups, caps; uint groupCount, capCount;
      Check(DeriveCapabilitySidsFromName(name, out groups, out groupCount, out caps, out capCount));
      try {
        if (capCount != 1) throw new IOException("Expected one workspace capability SID");
        return new SecurityIdentifier(Marshal.ReadIntPtr(caps));
      } finally { FreeSidArray(groups, groupCount); FreeSidArray(caps, capCount); }
    }
    static void Attribute(IntPtr list, int key, IntPtr data, int size) {
      Check(UpdateProcThreadAttribute(list, 0, (IntPtr)key, data, (IntPtr)size, IntPtr.Zero, IntPtr.Zero));
    }

    static bool IsLowerHex(char c) {
      return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    }

    static bool IsStrictUuid(string value) {
      if (value == null || value.Length != 36) return false;
      for (int i = 0; i < 36; ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
          if (value[i] != '-') return false;
        } else if (!IsLowerHex(value[i])) {
          return false;
        }
      }
      return true;
    }

    static bool IsStrictCancelNonce(string value) {
      if (value == null || value.Length != 64) return false;
      for (int i = 0; i < 64; ++i) {
        if (!IsLowerHex(value[i])) return false;
      }
      return true;
    }

    static bool IsStagedCancelSignalPath(string cancelFile, string stateDirectory) {
      if (String.IsNullOrEmpty(cancelFile) || String.IsNullOrEmpty(stateDirectory)) return false;
      string full = Path.GetFullPath(cancelFile);
      string parent = Path.GetDirectoryName(full);
      if (String.IsNullOrEmpty(parent)) return false;
      string expectedCache = Path.GetFullPath(Path.Combine(stateDirectory, ".unitflow-launcher-cache"));
      if (!String.Equals(parent.TrimEnd('\\', '/'), expectedCache.TrimEnd('\\', '/'), StringComparison.OrdinalIgnoreCase)) {
        return false;
      }
      string name = Path.GetFileName(full);
      if (String.IsNullOrEmpty(name) || !name.StartsWith("cancel-", StringComparison.Ordinal) ||
          !name.EndsWith(".sig", StringComparison.Ordinal)) {
        return false;
      }
      string uuidPart = name.Substring("cancel-".Length, name.Length - "cancel-".Length - ".sig".Length);
      return IsStrictUuid(uuidPart);
    }

    static bool ConstantTimeEquals(byte[] a, byte[] b) {
      if (a == null || b == null || a.Length != b.Length) return false;
      int diff = 0;
      for (int i = 0; i < a.Length; ++i) {
        diff |= a[i] ^ b[i];
      }
      return diff == 0;
    }

    static void VerifyNoReparseAncestors(string filePath) {
      string full = Path.GetFullPath(filePath);
      string cursor = Path.GetDirectoryName(full);
      string root = Path.GetPathRoot(full);
      while (!String.IsNullOrEmpty(cursor) && !String.Equals(cursor, root, StringComparison.OrdinalIgnoreCase)) {
        if ((File.GetAttributes(cursor) & FileAttributes.ReparsePoint) != 0) {
          throw new IOException("Reparse point in launcher ancestor directory");
        }
        string parent = Path.GetDirectoryName(cursor);
        if (String.Equals(parent, cursor, StringComparison.OrdinalIgnoreCase)) break;
        cursor = parent;
      }
    }

    static bool IsVerifiedCancelSignalPresent(string cancelFile, string expectedNonce, string stateDirectory) {
      if (!IsStrictCancelNonce(expectedNonce) || !IsStagedCancelSignalPath(cancelFile, stateDirectory)) {
        return false;
      }
      string full = Path.GetFullPath(cancelFile);
      using (SafeFileHandle handle = CreateFileW(
        full,
        GENERIC_READ | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero)) {
        if (handle.IsInvalid) {
          return false;
        }
        try {
          VerifyNoReparseAncestors(full);
          ByHandleFileInformation info;
          if (!GetFileInformationByHandle(handle, out info)) return false;
          if ((info.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0) return false;
          if (info.NumberOfLinks != 1u) return false;
          long size = (((long)info.FileSizeHigh) << 32) | (long)info.FileSizeLow;
          if (size != 64L) return false;
          byte[] buf = new byte[65];
          int total = 0;
          while (total < buf.Length) {
            uint readNow;
            byte[] chunk = new byte[buf.Length - total];
            if (!ReadFile(handle, chunk, (uint)chunk.Length, out readNow, IntPtr.Zero)) return false;
            if (readNow == 0u) break;
            Buffer.BlockCopy(chunk, 0, buf, total, (int)readNow);
            total += (int)readNow;
          }
          if (total != 64) return false;
          byte[] raw = new byte[64];
          Buffer.BlockCopy(buf, 0, raw, 0, 64);
          byte[] expectedBytes = Encoding.ASCII.GetBytes(expectedNonce);
          return ConstantTimeEquals(raw, expectedBytes);
        } catch (IOException) {
          return false;
        } catch (UnauthorizedAccessException) {
          return false;
        }
      }
    }

    public static int Run(string tier, string workspace, bool readOnly, string[] denied, string program, string command, string cwd, string stateDirectory, string[] readPaths) {
      // Strip internal launcher staging & graceful-cancel env vars so the
      // confined child process never observes staged paths or the cancel nonce.
      Environment.SetEnvironmentVariable("UNITFLOW_WIN_PAYLOAD", null);
      Environment.SetEnvironmentVariable("UNITFLOW_WIN_CS", null);
      string rawCancelFile = Environment.GetEnvironmentVariable("UNITFLOW_WIN_CANCEL_FILE");
      string rawCancelNonce = Environment.GetEnvironmentVariable("UNITFLOW_WIN_CANCEL_NONCE");
      if (rawCancelFile != null) Environment.SetEnvironmentVariable("UNITFLOW_WIN_CANCEL_FILE", null);
      if (rawCancelNonce != null) Environment.SetEnvironmentVariable("UNITFLOW_WIN_CANCEL_NONCE", null);
      string cancelFile = null;
      string cancelNonce = null;
      if (!String.IsNullOrEmpty(rawCancelFile) && !String.IsNullOrEmpty(rawCancelNonce) &&
          IsStrictCancelNonce(rawCancelNonce) && IsStagedCancelSignalPath(rawCancelFile, stateDirectory)) {
        cancelFile = Path.GetFullPath(rawCancelFile);
        cancelNonce = rawCancelNonce;
      }
      bool app = tier == "appcontainer-lpac-job";
      if (!app && tier != "restricted-token-acl-job") throw new ArgumentException("Unknown Windows tier");
      if ((denied != null && denied.Length > MaxInputPathListCount) ||
          (readPaths != null && readPaths.Length > MaxInputPathListCount)) {
        throw new IOException("Sandbox input path list exceeds maximum allowed entries (" + MaxInputPathListCount.ToString(CultureInfo.InvariantCulture) + ")");
      }
      if (cancelFile != null && IsVerifiedCancelSignalPresent(cancelFile, cancelNonce, stateDirectory)) {
        return 0;
      }
      using (var r = new Resources()) {
        string profile = "UnitFlow." + Guid.NewGuid().ToString("N");
        IntPtr sid, token = IntPtr.Zero;
        SecurityIdentifier principal;
        if (app) {
          Marshal.ThrowExceptionForHR(DeriveAppContainerSidFromAppContainerName(profile, out sid));

          r.Own(delegate { FreeSid(sid); });
          principal = new SecurityIdentifier(sid);
        } else {
          principal = TryDeriveRestrictedTokenSid(profile);
          if (principal == null) throw new IOException("Failed to derive synthetic restricted-token SID for profile " + profile);
          sid = r.Sid(principal);
          IntPtr original;
          Check(OpenProcessToken(GetCurrentProcess(), 0x008b, out original)); r.Own(delegate { CloseHandle(original); });
          // Restrict every access check, including reads. RESTRICTED_CODE lets
          // system DLLs with the OS restricted-code read ACE load normally.
          var restricted = new [] { new SidAttributes { sid = sid }, new SidAttributes {
            sid = r.Sid(new SecurityIdentifier(WellKnownSidType.RestrictedCodeSid, null)) } };
          Check(CreateRestrictedToken(original, 1, 0, IntPtr.Zero, 0, IntPtr.Zero, restricted.Length, restricted, out token));
          r.Own(delegate { CloseHandle(token); });
          var integrity = new SecurityIdentifier("S-1-16-4096");
          var label = new TokenMandatoryLabel { label = new SidAttributes { sid = r.Sid(integrity), attributes = 0x20 } };
          Check(SetTokenInformation(token, 25, ref label, Marshal.SizeOf(typeof(TokenMandatoryLabel))));
        }
        string[] effectiveDenied = EffectiveDeniedRoots(app, workspace, readPaths, denied, principal);
        PreflightDeniedPaths(effectiveDenied);
        Provision(r, Path.Combine(stateDirectory, ".unitflow-windows-grants"), profile, principal, app, workspace, readOnly, effectiveDenied, readPaths);

        var start = new ExtendedStartup(); start.startup.size = Marshal.SizeOf(typeof(ExtendedStartup));
        start.startup.flags = 0x100;
        IntPtr listBytes = IntPtr.Zero;
        int count = app ? 4 : 2;
        InitializeProcThreadAttributeList(IntPtr.Zero, count, 0, ref listBytes);
        start.attributes = r.Buffer(listBytes.ToInt32());
        Check(InitializeProcThreadAttributeList(start.attributes, count, 0, ref listBytes));
        r.Own(delegate { DeleteProcThreadAttributeList(start.attributes); });
        if (app) {
          var capEntries = new List<SecurityIdentifier>();
          // Allow read-only OS registry lookups (e.g. PowerShell/CLR runtime config) and
          // ETW provider registration (e.g. pwsh PSEtwLogProvider) inside LPAC while
          // keeping ALL_APPLICATION_PACKAGES opt-out (LPAC) and per-invocation workspace
          // ACL ownership strictly bound to the unique Package SID `principal` (in Capabilities.sid).
          capEntries.Add(WorkspaceCapability("registryRead"));
          capEntries.Add(WorkspaceCapability("lpacInstrumentation"));
          int stride = Marshal.SizeOf(typeof(SidAttributes));
          IntPtr cap = r.Buffer(checked(stride * capEntries.Count));
          for (int k = 0; k < capEntries.Count; ++k) {
            var entry = new SidAttributes { sid = r.Sid(capEntries[k]), attributes = 4u }; // SE_GROUP_ENABLED
            Marshal.StructureToPtr(entry, IntPtr.Add(cap, checked(k * stride)), false);
          }
          var caps = new Capabilities { sid = sid, capabilities = cap, count = (uint)capEntries.Count };
          int size = Marshal.SizeOf(typeof(Capabilities));
          IntPtr p = r.Buffer(size); Marshal.StructureToPtr(caps, p, false);
          Attribute(start.attributes, 0x20009, p, size);
          IntPtr lpac = r.Buffer(4); Marshal.WriteInt32(lpac, 1);
          Attribute(start.attributes, 0x2000f, lpac, 4);
        }
        IntPtr stdio = r.Buffer(3 * IntPtr.Size);
        for (int i = 0; i < 3; i++) {
          IntPtr duplicate;
          Check(DuplicateHandle(GetCurrentProcess(), GetStdHandle(-10-i), GetCurrentProcess(), out duplicate, 0, true, 2));
          r.Own(delegate { CloseHandle(duplicate); });
          Marshal.WriteIntPtr(stdio, i * IntPtr.Size, duplicate);
        }
        start.startup.stdin = Marshal.ReadIntPtr(stdio);
        start.startup.stdout = Marshal.ReadIntPtr(stdio, IntPtr.Size);
        start.startup.stderr = Marshal.ReadIntPtr(stdio, 2 * IntPtr.Size);
        Attribute(start.attributes, 0x20002, stdio, 3 * IntPtr.Size);
        IntPtr job = CreateJobObject(IntPtr.Zero, null); Check(job != IntPtr.Zero);
        r.Own(delegate { CloseHandle(job); });
        var limits = new Limits(); limits.basic.flags = 0x2000;
        Check(SetInformationJobObject(job, 9, ref limits, Marshal.SizeOf(typeof(Limits))));
        IntPtr jobs = r.Buffer(IntPtr.Size); Marshal.WriteIntPtr(jobs, job);
        // Atomic job membership at CreateProcess, with no unassigned child window.
        Attribute(start.attributes, 0x2000d, jobs, IntPtr.Size);
        if (cancelFile != null && IsVerifiedCancelSignalPresent(cancelFile, cancelNonce, stateDirectory)) {
          return 0;
        }
        ProcessInfo pi;
        var cmd = new StringBuilder(command);
        const uint flags = 0x08080000; // CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT
        Check(app ? CreateProcessW(program, cmd, IntPtr.Zero, IntPtr.Zero, true, flags, IntPtr.Zero, cwd, ref start, out pi) :
          CreateProcessAsUserW(token, program, cmd, IntPtr.Zero, IntPtr.Zero, true, flags, IntPtr.Zero, cwd, ref start, out pi));
        r.Own(delegate { CloseHandle(pi.process); }); CloseHandle(pi.thread);
        bool cancelled = false;
        if (cancelFile != null) {
          while (true) {
            uint waitStatus = WaitForSingleObject(pi.process, 50u);
            if (waitStatus == 0u) break;
            if (waitStatus != 258u) Check(false);
            if (IsVerifiedCancelSignalPresent(cancelFile, cancelNonce, stateDirectory)) {
              cancelled = true;
              if (!TerminateJobObject(job, 0u)) {
                int termErr = Marshal.GetLastWin32Error();
                uint checkStatus = WaitForSingleObject(pi.process, 0u);
                if (checkStatus != 0u) {
                  throw new IOException("Failed to terminate sandboxed job on cancel: " + new Win32Exception(termErr).Message, new Win32Exception(termErr));
                }
              }
              uint cancelWait = WaitForSingleObject(pi.process, 5000u);
              if (cancelWait == 258u) {
                throw new IOException("Timed out waiting for sandboxed process termination after cancel");
              }
              if (cancelWait != 0u) {
                Check(false);
              }
              break;
            }
          }
        } else {
          Check(WaitForSingleObject(pi.process, UInt32.MaxValue) == 0u);
        }
        if (cancelled) return 0;
        uint result; Check(GetExitCodeProcess(pi.process, out result)); return unchecked((int)result);
      }
    }

    static readonly byte[] BinaryPayloadMagic = Encoding.ASCII.GetBytes("UFWL1BIN");
    static readonly Regex StagedBinaryPayloadName = new Regex(
      @"\Apayload-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.bin\z",
      RegexOptions.CultureInvariant);
    static readonly Regex StagedJsonPayloadName = new Regex(
      @"\Apayload-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.json\z",
      RegexOptions.CultureInvariant);

    sealed class ParsedLauncherPayload {
      public string Tier;
      public string Workspace;
      public bool ReadOnly;
      public string[] Denied;
      public string Program;
      public string Command;
      public string Cwd;
      public string StateDirectory;
      public string[] ReadPaths;
    }

    static bool IsStagedPayloadPath(string payloadFile, Regex expectedBasename) {
      if (String.IsNullOrEmpty(payloadFile)) return false;
      string full = Path.GetFullPath(payloadFile);
      string dir = Path.GetDirectoryName(full);
      if (String.IsNullOrEmpty(dir)) return false;
      if (!String.Equals(Path.GetFileName(dir), ".unitflow-launcher-cache", StringComparison.OrdinalIgnoreCase))
        return false;
      if (!expectedBasename.IsMatch(Path.GetFileName(full)))
        return false;
      string cursor = dir;
      string root = Path.GetPathRoot(full);
      while (!String.IsNullOrEmpty(cursor) && !String.Equals(cursor, root, StringComparison.OrdinalIgnoreCase)) {
        if ((File.GetAttributes(cursor) & FileAttributes.ReparsePoint) != 0)
          throw new IOException("Reparse point in launcher payload cache directory");
        string parent = Path.GetDirectoryName(cursor);
        if (String.Equals(parent, cursor, StringComparison.OrdinalIgnoreCase)) break;
        cursor = parent;
      }
      return true;
    }

    static bool IsStagedBinaryPayloadPath(string payloadFile) {
      return IsStagedPayloadPath(payloadFile, StagedBinaryPayloadName);
    }

    static bool IsStagedJsonPayloadPath(string payloadFile) {
      return IsStagedPayloadPath(payloadFile, StagedJsonPayloadName);
    }

    static byte[] ReadAllBytesFromHandle(SafeFileHandle handle) {
      const int maxPayloadBytes = 16 * 1024 * 1024;
      using (var ms = new MemoryStream()) {
        byte[] chunk = new byte[16384];
        while (true) {
          uint bytesRead;
          if (!ReadFile(handle, chunk, (uint)chunk.Length, out bytesRead, IntPtr.Zero)) {
            int e = Marshal.GetLastWin32Error();
            throw new IOException("Failed to read launcher payload handle: " + new Win32Exception(e).Message, new Win32Exception(e));
          }
          if (bytesRead == 0) break;
          if (ms.Length + bytesRead > maxPayloadBytes)
            throw new IOException("Launcher payload exceeds maximum size");
          ms.Write(chunk, 0, (int)bytesRead);
        }
        return ms.ToArray();
      }
    }

    static void DeleteValidatedHandle(SafeFileHandle handle) {
      var disp = new FileDispositionInfoData { DeleteFile = true };
      if (!SetFileInformationByHandle(handle, FileDispositionInfo, ref disp, (uint)Marshal.SizeOf(typeof(FileDispositionInfoData)))) {
        int e = Marshal.GetLastWin32Error();
        throw new IOException("Failed to mark staged payload file for deletion: " + new Win32Exception(e).Message, new Win32Exception(e));
      }
    }

    static string ReadUtf8(BinaryReader r) {
      int len = r.ReadInt32();
      if (len < 0 || len > 1048576) throw new IOException("Invalid launcher payload length");
      byte[] bytes = r.ReadBytes(len);
      if (bytes.Length != len) throw new EndOfStreamException("Truncated launcher payload");
      return Encoding.UTF8.GetString(bytes);
    }
    static string[] ReadUtf8Array(BinaryReader r) {
      int count = r.ReadInt32();
      if (count < 0 || count > MaxInputPathListCount) throw new IOException("Invalid launcher payload array");
      string[] items = new string[count];
      for (int i = 0; i < count; ++i) items[i] = ReadUtf8(r);
      return items;
    }
    static ParsedLauncherPayload ParseBinaryPayload(byte[] raw) {
      if (raw == null || raw.Length < BinaryPayloadMagic.Length + 4)
        throw new IOException("Invalid launcher payload header");
      for (int i = 0; i < BinaryPayloadMagic.Length; ++i) {
        if (raw[i] != BinaryPayloadMagic[i])
          throw new IOException("Invalid launcher payload magic header");
      }
      using (var ms = new MemoryStream(raw, BinaryPayloadMagic.Length, raw.Length - BinaryPayloadMagic.Length, false))
      using (var reader = new BinaryReader(ms, Encoding.UTF8)) {
        int version = reader.ReadInt32();
        if (version != 1) throw new IOException("Unsupported launcher payload version");
        string tier = ReadUtf8(reader);
        if (tier != "appcontainer-lpac-job" && tier != "restricted-token-acl-job")
          throw new IOException("Invalid launcher payload tier");
        string workspace = ReadUtf8(reader);
        if (String.IsNullOrEmpty(workspace)) throw new IOException("Empty launcher payload workspace");
        byte roByte = reader.ReadByte();
        if (roByte != 0 && roByte != 1) throw new IOException("Invalid launcher payload readOnly flag");
        bool readOnly = roByte != 0;
        string[] denied = ReadUtf8Array(reader);
        string program = ReadUtf8(reader);
        if (String.IsNullOrEmpty(program)) throw new IOException("Empty launcher payload program");
        string command = ReadUtf8(reader);
        string cwd = ReadUtf8(reader);
        string stateDirectory = ReadUtf8(reader);
        if (String.IsNullOrEmpty(stateDirectory)) throw new IOException("Empty launcher payload stateDirectory");
        string[] readPaths = ReadUtf8Array(reader);
        if (ms.Position != ms.Length) throw new IOException("Trailing bytes in launcher payload");
        return new ParsedLauncherPayload {
          Tier = tier,
          Workspace = workspace,
          ReadOnly = readOnly,
          Denied = denied,
          Program = program,
          Command = command,
          Cwd = cwd,
          StateDirectory = stateDirectory,
          ReadPaths = readPaths,
        };
      }
    }
    static int RunBinary(byte[] raw) {
      ParsedLauncherPayload p = ParseBinaryPayload(raw);
      return Run(p.Tier, p.Workspace, p.ReadOnly, p.Denied, p.Program, p.Command, p.Cwd, p.StateDirectory, p.ReadPaths);
    }
    public static int Run(string base64Payload) {
      return RunBinary(Convert.FromBase64String(base64Payload));
    }
    // Used by the PowerShell fallback: pins payload-<uuid>.json via CreateFileW
    // (no FILE_SHARE_WRITE, with FILE_FLAG_OPEN_REPARSE_POINT), verifies regular
    // non-reparse single-link identity + full JSON & binary payload structure,
    // and deletes THAT EXACT HANDLE via SetFileInformationByHandle(FileDispositionInfo)
    // BEFORE closing it. Never deletes truncated, malformed, or unverified files.
    public static string ConsumeJson(string payloadFile) {
      if (String.IsNullOrEmpty(payloadFile))
        throw new IOException("Invalid launcher payload file");
      if (!IsStagedJsonPayloadPath(payloadFile))
        throw new IOException("Launcher payload file is not a staged JSON payload inside .unitflow-launcher-cache");
      using (SafeFileHandle handle = CreateFileW(
        payloadFile,
        GENERIC_READ | DELETE_ACCESS,
        FILE_SHARE_READ | FILE_SHARE_DELETE,
        IntPtr.Zero,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT,
        IntPtr.Zero)) {
        if (handle.IsInvalid) {
          int openErr = Marshal.GetLastWin32Error();
          throw new IOException("Failed to open staged JSON payload file: " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
        }
        ByHandleFileInformation fileInfo;
        if (!GetFileInformationByHandle(handle, out fileInfo)) {
          int infoErr = Marshal.GetLastWin32Error();
          throw new IOException("Failed to inspect staged JSON payload handle: " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
        }
        if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
          throw new IOException("Reparse point in launcher payload file");
        if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
          throw new IOException("Launcher payload path is a directory");
        if (fileInfo.NumberOfLinks != 1)
          throw new IOException("Launcher payload file failed regular single-link verification");
        byte[] rawJson = ReadAllBytesFromHandle(handle);
        string jsonText = Encoding.UTF8.GetString(rawJson);
        string b64 = new SimpleJsonParser(jsonText).ReadStagedJsonPayloadBase64();
        ParseBinaryPayload(Convert.FromBase64String(b64));
        DeleteValidatedHandle(handle);
        return b64;
      }
    }
    public static int Main(string[] args) {
      try {
        ParsedLauncherPayload parsed;
        if (args.Length == 2 && args[0] == "--payload-file") {
          string payloadFile = args[1];
          if (String.IsNullOrEmpty(payloadFile))
            throw new IOException("Invalid launcher payload file");
          if (!IsStagedBinaryPayloadPath(payloadFile))
            throw new IOException("Launcher payload file is not a staged binary payload inside .unitflow-launcher-cache");
          using (SafeFileHandle handle = CreateFileW(
            payloadFile,
            GENERIC_READ | DELETE_ACCESS,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
            IntPtr.Zero,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            IntPtr.Zero)) {
            if (handle.IsInvalid) {
              int openErr = Marshal.GetLastWin32Error();
              throw new IOException("Failed to open launcher payload file: " + new Win32Exception(openErr).Message, new Win32Exception(openErr));
            }
            ByHandleFileInformation fileInfo;
            if (!GetFileInformationByHandle(handle, out fileInfo)) {
              int infoErr = Marshal.GetLastWin32Error();
              throw new IOException("Failed to inspect launcher payload handle: " + new Win32Exception(infoErr).Message, new Win32Exception(infoErr));
            }
            if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
              throw new IOException("Reparse point in launcher payload file");
            if ((fileInfo.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
              throw new IOException("Launcher payload path is a directory");
            if (fileInfo.NumberOfLinks != 1)
              throw new IOException("Launcher payload file failed regular single-link verification");
            byte[] raw = ReadAllBytesFromHandle(handle);
            parsed = ParseBinaryPayload(raw);
            DeleteValidatedHandle(handle);
          }
        } else if (args.Length == 1) {
          parsed = ParseBinaryPayload(Convert.FromBase64String(args[0]));
        } else {
          throw new ArgumentException("Expected --payload-file <path> or single base64 launcher payload");
        }
        return Run(parsed.Tier, parsed.Workspace, parsed.ReadOnly, parsed.Denied,
          parsed.Program, parsed.Command, parsed.Cwd, parsed.StateDirectory, parsed.ReadPaths);
      } catch (Exception e) {
        Console.Error.WriteLine("unitflow sandbox: " + e.Message);
        return 125;
      }
    }
  }
}
